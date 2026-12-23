#!/usr/bin/env node
'use strict';
// Attribution Drift Verifier, Deterministic Draft Generator & Bundled Font / ML Model
// Weight License Scanner (`engine/attribution-audit.js`).
//
// Closes Gate 2 (`License-Clean`) blind spots beyond top-level lockfiles:
//   1. Attribution Coverage Drift Check:
//      Parses existing `THIRD_PARTY_LICENSES*` / `NOTICE*` files and cross-checks every
//      discovered `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `MIT`, and `MPL-2.0`
//      dependency against named entries, reporting `missingFromAttribution[]` and
//      `staleAttributionEntries[]` rather than only checking file existence.
//   2. Deterministic Draft Attribution Generator (`generateAttributionsDraft`):
//      Deterministically renders a clean, sorted `THIRD_PARTY_LICENSES.txt` draft from
//      scanned dependencies when requested via `--generate-attributions <outPath>` (writes
//      only to explicit `--out`/`--generate-attributions` or `.local/redline-audit/`,
//      never auto-mutating tracked repository files).
//   3. Bundled Font & ML Model Weight Asset Scanner:
//      Walks bounded non-test asset directories for bundled font files (`.woff2`, `.ttf`,
//      `.otf`) without sibling OFL/permissive license notices and ML weight artifacts /
//      manifests (`.safetensors`, `.gguf`, `.onnx`, `MODEL_CARD.md`, `config.json`)
//      flagging `NonCommercial`, `CC-BY-NC-*`, `RAIL-M`, `Llama-Community` MAU thresholds,
//      or `UNLICENSED` restrictions.
//
// Security & context-budget invariants:
//   - Zero external npm dependencies (Node >=18 built-ins only), zero subprocesses, zero network I/O.
//   - Fail-closed filesystem safety via `lib/fs-safe.js` (`O_NOFOLLOW`, bounded reads, atomic
//     writes, symlink rejection on targets and ancestors).
//   - Default compact JSON output strictly capped at `<= 8192` UTF-8 bytes (`<= 8 KiB`);
//     generated drafts and full reports offloaded only to explicit path or `.local/redline-audit/`.
//   - Framing invariant: always carries `framing: "pre-flight-risk-readiness-not-legal-counsel"`.

const fs = require('node:fs');
const path = require('node:path');

const {
  isPlainObject,
  makeSafeError,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
  readRegularFileSafe,
  atomicWriteFileSafe,
} = require('../lib/fs-safe');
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
  scrubString,
  scrubValue,
} = require('./datasets');
const { HARVEST_PERMISSIVE_SPDX } = require('./spdx-compat');
const {
  capToonPayload,
  parseOutputFormatFlag,
} = require('./toon-format');

const MAX_OUTPUT_BYTES = MAX_QUERY_OUTPUT_BYTES; // 8192 UTF-8 bytes
const MAX_ATTRIBUTION_FILE_BYTES = 2 * 1024 * 1024; // 2 MiB
const MAX_MANIFEST_READ_BYTES = 512 * 1024; // 512 KiB
const MAX_FONT_NOTICE_BYTES = 256 * 1024; // 256 KiB
const MAX_ASSET_WALK_FILES = 4000;
const MAX_ASSET_WALK_DIRS = 1000;
const MAX_ASSET_WALK_DEPTH = 10;

const CONTROL_CHAR_RE = /[\0\r\n]/;

const ATTRIBUTION_REQUIRED_SPDX = Object.freeze([
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'MIT',
  'MPL-2.0',
]);

const ATTRIBUTION_REQUIRED_CANONICAL_MAP = Object.freeze({
  'apache-2.0': 'Apache-2.0',
  'apache 2.0': 'Apache-2.0',
  'apache2': 'Apache-2.0',
  'bsd-2-clause': 'BSD-2-Clause',
  'bsd-2-clause-patent': 'BSD-2-Clause',
  'bsd-3-clause': 'BSD-3-Clause',
  'bsd': 'BSD-3-Clause',
  'mit': 'MIT',
  'mit/x11': 'MIT',
  'mpl-2.0': 'MPL-2.0',
  'mpl-2.0-no-copyleft-exception': 'MPL-2.0',
});

const HARVEST_SCAN_POLICY = Object.freeze({
  allowedSpdx: Object.freeze([]),
  reviewRequiredSpdx: HARVEST_PERMISSIVE_SPDX,
  blockedSpdx: Object.freeze([]),
});

const FONT_EXTENSIONS = Object.freeze(['.woff2', '.ttf', '.otf']);
const FONT_EXT_SET = new Set(FONT_EXTENSIONS);

const ML_WEIGHT_EXTENSIONS = Object.freeze(['.safetensors', '.gguf', '.onnx']);
const ML_WEIGHT_EXT_SET = new Set(ML_WEIGHT_EXTENSIONS);

// Note: Intentionally does NOT skip `assets/`, `public/`, `static/`, `fonts/`, `models/`,
// `weights/`, or `vendor/` because bundled fonts and ML weights typically live there.
const ASSET_SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  'out',
  '.ai-audit',
  '.maestro',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  '.local',
  '.crew',
  '.sloptimize',
  '.propellerhead-graph',
  'rustygraphify-out',
  '.worktrees',
  'worktrees',
]);

const TEST_DIR_NAMES = new Set([
  'test',
  'tests',
  '__tests__',
  'spec',
  'specs',
  '__mocks__',
  'fixtures',
  '__fixtures__',
  'e2e',
]);

const MODEL_DIR_NAMES = new Set([
  'models',
  'model',
  'weights',
  'checkpoints',
  'ml',
  'llm',
  'llms',
  'inference',
  'onnx',
  'gguf',
]);

const ML_CONFIG_KEY_SET = new Set([
  'model_type',
  'architectures',
  'transformers_version',
  'num_hidden_layers',
  'vocab_size',
  'hidden_size',
  'num_attention_heads',
  'quantization_config',
  'model_license',
  'gguf',
  'onnx',
  'bos_token_id',
  'eos_token_id',
  'max_position_embeddings',
]);

const ATTRIBUTION_FILE_RE =
  /^(?:third[_-]?party[_-]?(?:licenses?|notices?|attributions?)|notice)(?:\.[a-z0-9]+)?$/i;
const THIRD_PARTY_FILE_RE =
  /^third[_-]?party[_-]?(?:licenses?|notices?|attributions?)(?:\.[a-z0-9]+)?$/i;
const NOTICE_FILE_RE = /^notice(?:\.[a-z0-9]+)?$/i;
const LICENSE_FILE_RE = /^(?:license|licence|copying)(?:\.[a-z0-9]+)?$/i;

const FONT_NOTICE_FILE_RE =
  /^(?:ofl|sil[-_]?ofl|license|licence|copying|notice|readme|third[_-]?party[_-]?(?:licenses?|notices?))(?:[._-][a-z0-9._-]+)?(?:\.(?:txt|md|rst))?$/i;

const MODEL_CARD_FILE_RE = /^model[_-]?card(?:\.[a-z0-9]+)?$/i;

const NON_PACKAGE_HEADING_STOPWORDS = new Set([
  'license',
  'licenses',
  'licence',
  'licences',
  'notice',
  'notices',
  'copyright',
  'copyrights',
  'attribution',
  'attributions',
  'third-party',
  'third_party',
  'thirdparty',
  'package',
  'packages',
  'component',
  'components',
  'dependency',
  'dependencies',
  'library',
  'libraries',
  'module',
  'modules',
  'crate',
  'crates',
  'name',
  'version',
  'source',
  'url',
  'homepage',
  'repository',
  'notes',
  'note',
  'summary',
  'overview',
  'introduction',
  'disclaimer',
  'appendix',
  'table',
  'contents',
  'terms',
  'conditions',
  'warranty',
  'permissions',
  'limitations',
  'redistribution',
  'mit',
  'apache',
  'apache-2.0',
  'bsd',
  'bsd-2-clause',
  'bsd-3-clause',
  'mpl',
  'mpl-2.0',
  'isc',
  '0bsd',
  'cc0',
  'cc0-1.0',
  'unlicense',
  'zlib',
  'gpl',
  'lgpl',
  'agpl',
  'epl',
  'ofl',
  'ofl-1.1',
  'spdx',
  'none',
  'unknown',
  'unspecified',
  'end',
]);

const VALID_PKG_TOKEN_RE = /^(?:@[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*|[a-z0-9][a-z0-9._/-]*)$/i;
const PURE_NUMBER_OR_VERSION_RE = /^v?\d+(?:\.\d+)*(?:[-+][a-z0-9.-]+)?$/i;

const SEVERITY_RANK = Object.freeze({
  BLOCK: 3,
  FAIL: 2,
  WARN: 1,
  INFO: 0,
});

// ---------------------------------------------------------------------------
// Generic Utilities
// ---------------------------------------------------------------------------

function toPosixRel(absRoot, fullPath) {
  return path.relative(absRoot, fullPath).replace(/\\/g, '/');
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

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

function normalizeSpdxAttributionToken(rawToken) {
  const cleaned = String(rawToken || '').trim().toLowerCase();
  if (!cleaned) return null;
  if (Object.prototype.hasOwnProperty.call(ATTRIBUTION_REQUIRED_CANONICAL_MAP, cleaned)) {
    return ATTRIBUTION_REQUIRED_CANONICAL_MAP[cleaned];
  }
  // Handle `Apache-2.0 WITH LLVM-exception` style tokens by checking base license before WITH.
  const base = cleaned.split(/\s+with\s+/i)[0].trim();
  if (Object.prototype.hasOwnProperty.call(ATTRIBUTION_REQUIRED_CANONICAL_MAP, base)) {
    return ATTRIBUTION_REQUIRED_CANONICAL_MAP[base];
  }
  return null;
}

function extractRequiredAttributionLicenses(dep, effectivePolicy) {
  const rawExpr = typeof dep.expression === 'string' && dep.expression.trim()
    ? dep.expression.trim()
    : (typeof dep.license === 'string' ? dep.license.trim() : '');

  // Prefer elected branch when an OR expression picked a specific permissive license
  // (e.g. `(CC0-1.0 OR MIT)` -> `CC0-1.0` does not mandate attribution; `(MIT OR GPL-3.0-only)` -> `MIT` does).
  let candidateTokens = [];
  if (typeof dep.elected === 'string' && dep.elected.trim()) {
    const electedEval = evaluateSpdxExpression(dep.elected, effectivePolicy);
    candidateTokens = Array.isArray(electedEval.licenses) && electedEval.licenses.length > 0
      ? electedEval.licenses
      : [dep.elected.trim()];
  } else if (rawExpr && rawExpr !== '(missing)') {
    const ev = evaluateSpdxExpression(rawExpr, effectivePolicy);
    if (ev.elected) {
      const electedEval = evaluateSpdxExpression(ev.elected, effectivePolicy);
      candidateTokens = Array.isArray(electedEval.licenses) && electedEval.licenses.length > 0
        ? electedEval.licenses
        : [ev.elected];
    } else if (Array.isArray(ev.licenses) && ev.licenses.length > 0) {
      candidateTokens = ev.licenses;
    }
  } else if (Array.isArray(dep.licenses) && dep.licenses.length > 0) {
    candidateTokens = dep.licenses;
  }

  const required = [];
  const seen = new Set();
  for (const tok of candidateTokens) {
    const canonical = normalizeSpdxAttributionToken(tok);
    if (canonical && !seen.has(canonical)) {
      seen.add(canonical);
      required.push(canonical);
    }
  }
  return required;
}

function isRootDependencyEntry(dep) {
  if (!dep || typeof dep !== 'object') return true;
  if (dep.isRoot === true) return true;
  if (dep.name === '(root)' || dep.name === '(crate)' || dep.name === '(python-pkg)') return true;
  const src = typeof dep.source === 'string'
    ? dep.source
    : (Array.isArray(dep.sources) && dep.sources.length === 1 ? dep.sources[0] : '');
  if (src === 'package.json' || src === 'Cargo.toml' || src === 'pyproject.toml') {
    return true;
  }
  return false;
}

function normalizeDependencyList(rawDeps, effectivePolicy) {
  const byName = new Map();
  const rootNames = new Set();
  const list = Array.isArray(rawDeps) ? rawDeps : [];

  // Pass 1: collect root package names (including root manifests so `package-lock.json`'s
  // `""` root entry is excluded as self rather than treated as a third-party dependency).
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const rawName = typeof item.name === 'string' ? item.name.trim() : '';
    if (!rawName) continue;
    if (isRootDependencyEntry(item)) {
      rootNames.add(rawName.toLowerCase());
    }
  }

  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const rawName = typeof item.name === 'string' ? item.name.trim() : '';
    if (!rawName) continue;

    if (isRootDependencyEntry(item) || rootNames.has(rawName.toLowerCase())) {
      continue;
    }

    const name = scrubString(rawName, 96);
    const version = scrubString(String(item.version || '').trim(), 32);
    const expression = scrubString(
      String(item.expression || item.license || '(missing)').trim() || '(missing)',
      160
    );
    const source = scrubString(
      typeof item.source === 'string'
        ? item.source
        : (Array.isArray(item.sources) && item.sources.length > 0 ? item.sources[0] : 'lockfile'),
      64
    );
    const evalRes =
      !item.status || !(typeof item.elected === 'string' && item.elected.trim())
        ? evaluateSpdxExpression(expression, effectivePolicy)
        : null;
    const elected = typeof item.elected === 'string' && item.elected.trim()
      ? scrubString(item.elected.trim(), 96)
      : (evalRes && evalRes.elected ? scrubString(evalRes.elected, 96) : null);
    const resolvedStatus = item.status || (evalRes ? evalRes.status : 'unknown');

    const requiredLicenses = extractRequiredAttributionLicenses(
      { expression, elected, licenses: item.licenses },
      effectivePolicy
    );

    const key = `${name.toLowerCase()}::${version.toLowerCase()}`;
    const existing = byName.get(key);
    if (!existing) {
      byName.set(key, {
        name,
        version,
        expression,
        elected,
        source,
        status: resolvedStatus,
        requiredLicenses,
      });
    } else {
      if (existing.expression === '(missing)' && expression !== '(missing)') {
        existing.expression = expression;
        existing.elected = elected;
        existing.status = resolvedStatus;
      }
      for (const lic of requiredLicenses) {
        if (!existing.requiredLicenses.includes(lic)) {
          existing.requiredLicenses.push(lic);
        }
      }
    }
  }

  const normalized = [...byName.values()];
  normalized.sort((a, b) =>
    a.name.toLowerCase().localeCompare(b.name.toLowerCase()) ||
    a.version.localeCompare(b.version) ||
    a.expression.localeCompare(b.expression)
  );
  return { dependencies: normalized, rootNames };
}

function collectDependenciesForAttribution(absRoot, options = {}) {
  const env = options.env || process.env;
  const ledger = !options.licensePolicy ? readLedger(absRoot, env) : null;
  const effectivePolicy = options.licensePolicy || (ledger && ledger.licensePolicy) || DEFAULT_LICENSE_POLICY;

  if (Array.isArray(options.dependencies)) {
    const normalized = normalizeDependencyList(options.dependencies, effectivePolicy);
    const manifestsScanned = Array.isArray(options.manifestsScanned) ? options.manifestsScanned : ['provided'];
    const hasLockfile = manifestsScanned.some((m) =>
      /^(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|go\.sum)$/i.test(m)
    );
    return {
      ...normalized,
      manifestsScanned,
      hasDepInventory: options.hasDepInventory !== undefined
        ? Boolean(options.hasDepInventory)
        : (hasLockfile || normalized.dependencies.length > 0),
      effectivePolicy,
    };
  }

  // Single-pass zero-duplication lockfile harvest via `hooks/scanner.js`.
  // Strip synthetic HARVEST_SCAN_POLICY `status`/`elected` so `normalizeDependencyList`
  // evaluates every harvested expression cleanly against `effectivePolicy`.
  const scan = scanLicenses(absRoot, HARVEST_SCAN_POLICY);
  const harvested = [
    ...(Array.isArray(scan.blocked) ? scan.blocked : []),
    ...(Array.isArray(scan.reviewRequired) ? scan.reviewRequired : []),
    ...(Array.isArray(scan.unknown) ? scan.unknown : []),
  ].map(({ status: _ignoredStatus, elected: _ignoredElected, ...rest }) => rest);
  const normalized = normalizeDependencyList(harvested, effectivePolicy);
  const manifestsScanned = Array.isArray(scan.manifestsScanned) ? scan.manifestsScanned : [];
  const hasLockfile = manifestsScanned.some((m) =>
    /^(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|go\.sum)$/i.test(m)
  );

  return {
    ...normalized,
    manifestsScanned,
    hasDepInventory: hasLockfile || normalized.dependencies.length > 0,
    effectivePolicy,
  };
}

// ---------------------------------------------------------------------------
// 1. Attribution File Discovery & Coverage Drift Verifier
// ---------------------------------------------------------------------------

function findAttributionFiles(absRoot) {
  const candidateDirs = [absRoot];
  const docsDir = path.join(absRoot, 'docs');
  try {
    const st = fs.lstatSync(docsDir);
    if (!st.isSymbolicLink() && st.isDirectory()) {
      candidateDirs.push(docsDir);
    }
  } catch {
    // docs/ absent
  }

  let hasLicense = false;
  let hasNotice = false;
  let hasThirdPartyLicenses = false;
  const licenseFiles = [];
  const attributionFiles = [];
  const symlinkSkipped = [];

  for (const dir of candidateDirs) {
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    const isRootDir = dir === absRoot;
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      const rel = toPosixRel(absRoot, full);

      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        continue;
      }

      if (ent.isSymbolicLink() || st.isSymbolicLink()) {
        if (ATTRIBUTION_FILE_RE.test(ent.name) || (isRootDir && LICENSE_FILE_RE.test(ent.name))) {
          symlinkSkipped.push(rel);
        }
        continue;
      }
      if (!st.isFile()) continue;

      if (isRootDir && LICENSE_FILE_RE.test(ent.name)) {
        hasLicense = true;
        licenseFiles.push(rel);
      }
      if (ATTRIBUTION_FILE_RE.test(ent.name)) {
        if (THIRD_PARTY_FILE_RE.test(ent.name)) hasThirdPartyLicenses = true;
        if (NOTICE_FILE_RE.test(ent.name)) hasNotice = true;
        attributionFiles.push({ full, rel, name: ent.name });
      }
    }
  }

  return {
    hasLicense,
    hasNotice,
    hasThirdPartyLicenses,
    licenseFiles,
    attributionFiles,
    symlinkSkipped,
  };
}

function cleanCandidatePackageToken(raw) {
  let tok = String(raw || '').trim();
  if (!tok || tok.length > 256) return null;
  // Strip markdown emphasis/code wrappers and trailing punctuation.
  tok = tok.replace(/^[*_`"'[\]()]+/, '').replace(/[*_`"'[\](),:;]+$/, '');
  if (!tok) return null;

  // Split trailing `@version` while preserving npm `@scope/name` prefix.
  let version = '';
  const atIdx = tok.startsWith('@') ? tok.indexOf('@', 1) : tok.indexOf('@');
  if (atIdx > 0) {
    const maybeVer = tok.slice(atIdx + 1).trim();
    if (/^v?\d/i.test(maybeVer)) {
      version = maybeVer;
      tok = tok.slice(0, atIdx).trim();
    }
  }

  if (!tok || tok.length > 96) return null;
  if (!VALID_PKG_TOKEN_RE.test(tok)) return null;
  if (PURE_NUMBER_OR_VERSION_RE.test(tok)) return null;
  if (tok.includes('..') || tok.startsWith('/') || tok.endsWith('/')) return null;

  const lower = tok.toLowerCase();
  if (NON_PACKAGE_HEADING_STOPWORDS.has(lower)) return null;
  // Reject bare single-letter non-scoped tokens.
  if (tok.length < 2) return null;

  return { name: tok, normalizedName: lower, version };
}

function parseEntryLineTail(rest) {
  const text = String(rest || '').trim();
  let version = '';
  let license = '';

  const verParen = /^\(?\s*v?(\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?)\s*\)?/.exec(text);
  if (verParen) {
    version = verParen[1];
  }
  const licMatch = /\b(Apache-2\.0|BSD-2-Clause|BSD-3-Clause|MIT|MPL-2\.0|ISC|0BSD|CC0-1\.0|LGPL-[0-9.]+(?:-[a-z-]+)?|EPL-[0-9.]+|Zlib|Unlicense)\b/i.exec(text);
  if (licMatch) {
    license = licMatch[1];
  }
  return { version, license };
}

function isBoilerplateLicenseLine(trimmedLine) {
  if (!trimmedLine) return true;
  if (/^(?:={4,}|-{4,}|\*{4,}|_{4,})$/.test(trimmedLine)) return true;
  return /^(?:Permission is hereby granted|THE SOFTWARE IS PROVIDED|Redistribution and use in source|Licensed under the Apache License|Copyright\s+(?:\(c\)|©)?\s*\d{4}|All rights reserved|Pre-flight draft generated by RedLine)/i.test(trimmedLine);
}

function parseAttributionFile(content, fileRel = 'THIRD_PARTY_LICENSES.txt') {
  const text = String(content || '').replace(/\r\n/g, '\n');
  const lines = text.split('\n');
  const entries = [];
  const seenNormalized = new Set();
  const nonBoilerplateLines = [];

  let inCodeFence = false;
  let lastEntry = null;

  const recordEntry = (candidate, lineNum, extraVersion = '', extraLicense = '') => {
    if (!candidate) return null;
    if (seenNormalized.has(candidate.normalizedName)) {
      const existing = entries.find((e) => e.normalizedName === candidate.normalizedName);
      if (existing) {
        if (!existing.version && (candidate.version || extraVersion)) {
          existing.version = scrubString(candidate.version || extraVersion, 32);
        }
        if (!existing.license && extraLicense) {
          existing.license = scrubString(extraLicense, 96);
        }
      }
      return existing || null;
    }
    seenNormalized.add(candidate.normalizedName);
    const entry = {
      name: scrubString(candidate.name, 96),
      normalizedName: candidate.normalizedName,
      version: scrubString(candidate.version || extraVersion || '', 32),
      license: scrubString(extraLicense || '', 96),
      file: scrubString(fileRel, 128),
      line: lineNum,
    };
    entries.push(entry);
    return entry;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    const lineNum = i + 1;

    if (trimmed.startsWith('```')) {
      inCodeFence = !inCodeFence;
      continue;
    }
    if (inCodeFence) continue;
    if (!trimmed) {
      lastEntry = null;
      continue;
    }
    if (!isBoilerplateLicenseLine(trimmed)) {
      nonBoilerplateLines.push(trimmed);
    }

    // 1. Key-value metadata continuation (`Version:` / `License:` right after `Package:`).
    if (lastEntry) {
      const verKv = /^Version\s*:\s*([^\s#]+)\s*$/i.exec(trimmed);
      if (verKv) {
        const v = verKv[1].trim();
        if (v && v.toLowerCase() !== 'unspecified' && !lastEntry.version) {
          lastEntry.version = scrubString(v, 32);
        }
        continue;
      }
      const licKv = /^License\s*:\s*(.+?)\s*$/i.exec(trimmed);
      if (licKv) {
        if (!lastEntry.license) {
          lastEntry.license = scrubString(licKv[1].trim(), 96);
        }
        continue;
      }
    }

    // 2. Explicit structured key-value lines (`Package: foo`, `Component: @scope/pkg`, `Crate: serde`, etc.)
    const kvMatch = /^(?:Package|Component|Dependency|Library|Crate|Module|Name)\s*:\s*([^\s,;()]+)(.*)$/i.exec(trimmed);
    if (kvMatch) {
      const cand = cleanCandidatePackageToken(kvMatch[1]);
      if (cand) {
        const tail = parseEntryLineTail(kvMatch[2]);
        lastEntry = recordEntry(cand, lineNum, tail.version, tail.license);
        continue;
      }
    }

    // 3. Markdown table row (`| pkg | 1.2.3 | Apache-2.0 |`)
    if (trimmed.startsWith('|') && trimmed.includes('|')) {
      const cells = trimmed
        .replace(/^\|/, '')
        .replace(/\|$/, '')
        .split('|')
        .map((c) => c.trim());
      if (cells.length >= 2) {
        // Skip separator row (`| --- | --- |`)
        if (cells.every((c) => /^:?-{2,}:?$/.test(c) || c === '')) {
          lastEntry = null;
          continue;
        }
        const firstCellRaw = cells[0];
        // Skip multi-word prose headers (e.g., `Third Party Package`)
        if (!/\s/.test(firstCellRaw.replace(/[*_`]/g, '').trim())) {
          const cand = cleanCandidatePackageToken(firstCellRaw);
          if (cand) {
            const tail = parseEntryLineTail(cells.slice(1).join(' '));
            lastEntry = recordEntry(cand, lineNum, tail.version, tail.license);
            continue;
          }
        }
      }
    }

    // 4. Markdown heading (`## express (4.19.2) — MIT`, `### @scope/pkg@1.0.0`, `## lodash`)
    const headingMatch = /^#{1,6}\s+([^\s]+)(?:\s+(.*))?$/.exec(trimmed);
    if (headingMatch) {
      const firstTok = headingMatch[1];
      const rest = (headingMatch[2] || '').trim();
      const hasStructuredSeparator =
        !rest ||
        /^(?:[-–—:]|\(|@|v?\d+\.\d+)/.test(rest);
      if (hasStructuredSeparator) {
        const cand = cleanCandidatePackageToken(firstTok);
        if (cand) {
          const tail = parseEntryLineTail(rest);
          lastEntry = recordEntry(cand, lineNum, tail.version, tail.license);
          continue;
        }
      }
      lastEntry = null;
      continue;
    }

    // 5. Markdown bullet list item (`- **lodash** (4.17.21) - MIT`, `* @scope/pkg@1.0.0 (Apache-2.0)`)
    const bulletMatch = /^[-*+]\s+([^\s]+)(?:\s+(.*))?$/.exec(trimmed);
    if (bulletMatch) {
      const firstTok = bulletMatch[1];
      const rest = (bulletMatch[2] || '').trim();
      const hasStructuredCue =
        firstTok.includes('@') ||
        firstTok.startsWith('`') ||
        firstTok.startsWith('**') ||
        !rest ||
        /^(?:[-–—:]|\(|v?\d+\.\d+)/.test(rest) ||
        /\b(?:MIT|Apache-2\.0|BSD-[23]-Clause|MPL-2\.0|ISC|0BSD|CC0-1\.0|Zlib|LGPL|EPL)\b/i.test(rest);
      if (hasStructuredCue) {
        const cand = cleanCandidatePackageToken(firstTok);
        if (cand) {
          const tail = parseEntryLineTail(rest);
          lastEntry = recordEntry(cand, lineNum, tail.version, tail.license);
          continue;
        }
      }
    }

    // 6. Plain single-line dependency entry (`lodash (4.17.21) - MIT` or `@scope/pkg@1.2.3 (Apache-2.0)`)
    const plainMatch = /^([@A-Za-z0-9][A-Za-z0-9._/@-]{1,95})\s+(?:\(v?\d+\.\d+[^)]*\)|v?\d+\.\d+[A-Za-z0-9._+-]*)\s*(?:[-–—:]\s*|\()/.exec(trimmed) ||
      /^([@A-Za-z0-9][A-Za-z0-9._/@-]{1,95})\s+[-–—]\s+(?:Apache-2\.0|BSD-[23]-Clause|MIT|MPL-2\.0|ISC|0BSD|CC0-1\.0|LGPL|EPL|Zlib)/i.exec(trimmed);
    if (plainMatch) {
      const cand = cleanCandidatePackageToken(plainMatch[1]);
      if (cand) {
        const tail = parseEntryLineTail(trimmed.slice(plainMatch[1].length));
        lastEntry = recordEntry(cand, lineNum, tail.version, tail.license);
        continue;
      }
    }

    lastEntry = null;
  }

  return {
    entries,
    nonBoilerplateText: nonBoilerplateLines.join('\n'),
  };
}

function isDependencyMentionedInProse(depName, nonBoilerplateText) {
  if (!depName || !nonBoilerplateText) return false;
  const escaped = escapeRegExp(depName);
  // Require strict package-token boundaries so e.g. `ms` does not match `terms` or `items`.
  if (depName.length < 3 && !depName.startsWith('@')) {
    const strictShortRe = new RegExp(`(?:\`${escaped}\`|\\*\\*${escaped}\\*\\*|\\b${escaped}(?:@\\d|\\s*\\(\\d))`, 'i');
    return strictShortRe.test(nonBoilerplateText);
  }
  const boundaryRe = new RegExp(`(?<![A-Za-z0-9_@./-])${escaped}(?![A-Za-z0-9_./-])`, 'i');
  return boundaryRe.test(nonBoilerplateText);
}

function checkAttributionDrift(absRoot, dependencies, options = {}) {
  const env = options.env || process.env;
  const ledger = !options.licensePolicy ? readLedger(absRoot, env) : null;
  const effectivePolicy = options.licensePolicy || (ledger && ledger.licensePolicy) || DEFAULT_LICENSE_POLICY;

  const depInfo = Array.isArray(dependencies)
    ? {
        ...normalizeDependencyList(dependencies, effectivePolicy),
        hasDepInventory: options.hasDepInventory !== undefined ? Boolean(options.hasDepInventory) : true,
      }
    : collectDependenciesForAttribution(absRoot, { ...options, licensePolicy: effectivePolicy });

  const discovered = findAttributionFiles(absRoot);
  const parsedEntries = [];
  const parsedByNormalizedName = new Map();
  const proseChunks = [];
  const unreadableFiles = [];

  for (const fileInfo of discovered.attributionFiles) {
    try {
      const raw = readRegularFileSafe(fileInfo.full, {
        maxBytes: MAX_ATTRIBUTION_FILE_BYTES,
        encoding: 'utf8',
        label: fileInfo.rel,
      });
      const parsed = parseAttributionFile(raw, fileInfo.rel);
      if (parsed.nonBoilerplateText) {
        proseChunks.push(parsed.nonBoilerplateText);
      }
      for (const entry of parsed.entries) {
        if (!parsedByNormalizedName.has(entry.normalizedName)) {
          parsedByNormalizedName.set(entry.normalizedName, entry);
          parsedEntries.push(entry);
        }
      }
    } catch (err) {
      unreadableFiles.push({
        file: scrubString(fileInfo.rel, 128),
        code: (err && err.code) || 'READ_ERROR',
      });
    }
  }

  const combinedProse = proseChunks.join('\n');

  // Build deduplicated maps by canonical package name for cross-checking.
  const activeDepNames = new Set(depInfo.rootNames);
  const requiredDepsByName = new Map();

  for (const dep of depInfo.dependencies) {
    const norm = dep.name.toLowerCase();
    activeDepNames.add(norm);

    if (dep.requiredLicenses.length > 0) {
      const existing = requiredDepsByName.get(norm);
      if (!existing) {
        requiredDepsByName.set(norm, {
          name: dep.name,
          version: dep.version,
          expression: dep.expression,
          requiredLicenses: [...dep.requiredLicenses],
          source: dep.source,
        });
      } else {
        for (const lic of dep.requiredLicenses) {
          if (!existing.requiredLicenses.includes(lic)) {
            existing.requiredLicenses.push(lic);
          }
        }
      }
    }
  }

  const missingFromAttribution = [];
  let coveredCount = 0;

  for (const [normName, dep] of requiredDepsByName.entries()) {
    const isCovered =
      parsedByNormalizedName.has(normName) ||
      isDependencyMentionedInProse(dep.name, combinedProse);
    if (isCovered) {
      coveredCount += 1;
    } else {
      missingFromAttribution.push(dep);
    }
  }

  missingFromAttribution.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));

  const staleAttributionEntries = [];
  if (depInfo.hasDepInventory) {
    for (const entry of parsedEntries) {
      if (!activeDepNames.has(entry.normalizedName)) {
        staleAttributionEntries.push({
          name: entry.name,
          ...(entry.version ? { version: entry.version } : {}),
          file: entry.file,
          line: entry.line,
        });
      }
    }
    staleAttributionEntries.sort((a, b) =>
      a.name.toLowerCase().localeCompare(b.name.toLowerCase()) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line
    );
  }

  const requiredCount = requiredDepsByName.size;
  const requiresAttribution = requiredCount > 0;
  const missingAttributionFile = requiresAttribution && discovered.attributionFiles.length === 0;
  const driftDetected = missingFromAttribution.length > 0 || staleAttributionEntries.length > 0;

  return {
    hasLicense: discovered.hasLicense,
    hasNotice: discovered.hasNotice,
    hasThirdPartyLicenses: discovered.hasThirdPartyLicenses,
    attributionFiles: discovered.attributionFiles.map((f) => f.rel),
    symlinkSkipped: discovered.symlinkSkipped,
    unreadableFiles,
    requiredCount,
    coveredCount,
    parsedEntriesCount: parsedEntries.length,
    requiresAttribution,
    missingAttributionFile,
    driftDetected,
    missingFromAttribution,
    staleAttributionEntries,
  };
}

// ---------------------------------------------------------------------------
// 2. Deterministic Attribution Draft Generator (`generateAttributionsDraft`)
// ---------------------------------------------------------------------------

function noticeRequirementLabel(dep) {
  if (dep.status === 'blocked') return 'blocked-do-not-ship';
  if (dep.status === 'reviewRequired') return 'review-required';
  if (Array.isArray(dep.requiredLicenses) && dep.requiredLicenses.length > 0) {
    return 'required';
  }
  return 'recommended';
}

function renderAttributionsDraft(dependencies, options = {}) {
  const effectivePolicy = options.licensePolicy || DEFAULT_LICENSE_POLICY;
  const { dependencies: normalized } = normalizeDependencyList(dependencies, effectivePolicy);

  const includeAll = options.includeAll !== false;
  const selected = includeAll
    ? normalized
    : normalized.filter((d) => d.requiredLicenses.length > 0);

  const projectName = scrubString(options.projectName || 'Repository', 80) || 'Repository';
  const lines = [
    `THIRD-PARTY SOFTWARE LICENSES AND NOTICES — ${projectName}`,
    '================================================================================',
    'Pre-flight draft generated by RedLine (`pre-flight-risk-readiness-not-legal-counsel`).',
    'Verify upstream copyright statements, NOTICE files, and full license texts before distribution.',
    '',
    `Total Third-Party Packages: ${selected.length}`,
    '',
  ];

  if (selected.length === 0) {
    lines.push('No third-party dependencies were discovered in scanned manifests or lockfiles.');
    lines.push('');
  } else {
    for (const dep of selected) {
      lines.push('--------------------------------------------------------------------------------');
      lines.push(`Package: ${dep.name}`);
      lines.push(`Version: ${dep.version || 'unspecified'}`);
      lines.push(`License: ${dep.expression}`);
      if (dep.elected && dep.elected !== dep.expression) {
        lines.push(`Elected: ${dep.elected}`);
      }
      lines.push(`Source: ${dep.source}`);
      lines.push(`Notice Requirement: ${noticeRequirementLabel(dep)}`);
      lines.push('');
    }
  }

  lines.push('================================================================================');
  lines.push('Attribution Checklist Reminders');
  lines.push('- Apache-2.0: Retain upstream LICENSE and NOTICE files (Section 4(d)) and mark modifications.');
  lines.push('- BSD-2-Clause / BSD-3-Clause / MIT: Preserve copyright notices and permission/disclaimer text.');
  lines.push('- MPL-2.0: Disclose source for modified MPL-2.0 files and keep file-level license headers.');
  lines.push('');

  const text = lines.join('\n');
  return {
    text,
    bytes: Buffer.byteLength(text, 'utf8'),
    packageCount: selected.length,
    packages: selected.map((d) => ({
      name: d.name,
      version: d.version,
      expression: d.expression,
    })),
  };
}

function resolveDraftOutputPath(absRoot, outPath, saveArtifact) {
  const explicit = typeof outPath === 'string' && outPath.trim() ? outPath.trim() : null;
  if (!explicit && !saveArtifact) return null;

  if (explicit) {
    if (CONTROL_CHAR_RE.test(explicit)) {
      throw makeSafeError('INVALID_PATH', 'Refusing control characters in attribution draft output path');
    }
    return path.isAbsolute(explicit) ? path.resolve(explicit) : path.resolve(absRoot, explicit);
  }

  return path.join(absRoot, '.local', 'redline-audit', 'THIRD_PARTY_LICENSES.draft.txt');
}

function formatSafeReportedPath(absRoot, targetPath) {
  const rel = toPosixRel(absRoot, targetPath);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return rel;
  }
  return path.basename(targetPath);
}

function generateAttributionsDraft(optionsOrDeps = {}, maybeOptions = {}) {
  const opts = Array.isArray(optionsOrDeps)
    ? { ...maybeOptions, dependencies: optionsOrDeps }
    : (isPlainObject(optionsOrDeps) ? optionsOrDeps : {});

  const absRoot = path.resolve(opts.root || process.cwd());
  const rootStat = assertRealOrMissingNoSymlink(absRoot, 'scan root');
  if (!rootStat || !rootStat.isDirectory()) {
    throw makeSafeError('INVALID_ROOT', 'Scan root does not exist or is not a directory');
  }

  const collected = collectDependenciesForAttribution(absRoot, {
    dependencies: opts.dependencies,
    licensePolicy: opts.licensePolicy,
  });

  const draft = renderAttributionsDraft(collected.dependencies, {
    projectName: opts.projectName || path.basename(absRoot),
    includeAll: opts.includeAll,
    licensePolicy: collected.effectivePolicy,
  });

  const targetPath = resolveDraftOutputPath(
    absRoot,
    opts.outPath || opts.generateAttributionsPath,
    Boolean(opts.saveArtifact)
  );

  let writtenPath = null;
  if (targetPath) {
    // Fail-closed symlink and directory verification before writing atomically via lib/fs-safe.js.
    assertNoSymlinkAncestors(path.dirname(targetPath), 'attribution draft output directory');
    const existing = assertRealOrMissingNoSymlink(targetPath, 'attribution draft output file');
    if (existing && existing.isDirectory()) {
      throw makeSafeError('EISDIR', 'Attribution draft output path points to an existing directory');
    }

    atomicWriteFileSafe(targetPath, draft.text, {
      encoding: 'utf8',
      mode: 0o600,
      dirMode: 0o700,
      label: 'attribution draft',
    });
    writtenPath = formatSafeReportedPath(absRoot, targetPath);
  }

  return {
    ok: true,
    framing: REQUIRED_FRAMING,
    writtenPath,
    bytes: draft.bytes,
    packageCount: draft.packageCount,
    text: draft.text,
  };
}

// ---------------------------------------------------------------------------
// 3. Bundled Font & ML Model Weight Asset Scanner
// ---------------------------------------------------------------------------

function classifyFontNoticeText(text, filename) {
  const raw = String(text || '');
  const lowerName = String(filename || '').toLowerCase();

  // Check restricted / non-commercial / proprietary cues first.
  const restrictedMatch =
    /\b(CC-BY-NC(?:-[A-Z0-9.-]+)?|Non[-_ ]?Commercial|UNLICENSED)\b/i.exec(raw) ||
    /\b(commercial\s+license\s+required|for\s+personal\s+use\s+only|evaluation\s+only|trial\s+license|proprietary\s+font)\b/i.exec(raw);
  if (restrictedMatch) {
    return {
      status: 'blocked',
      license: scrubString(restrictedMatch[1], 64),
      reason: `Font sibling notice declares restricted license cue (${scrubString(restrictedMatch[1], 48)})`,
    };
  }

  // Check OFL and permissive license cues.
  if (
    /^sil[-_]?ofl|^ofl(?:[._-]|$)/i.test(lowerName) ||
    /\bSIL\s+Open\s+Font\s+License\b|\bOFL[- ]?1\.[01]\b/i.test(raw)
  ) {
    return { status: 'allowed', license: 'OFL-1.1', reason: 'Sibling SIL Open Font License notice found' };
  }
  const spdxHeader = /SPDX-License-Identifier\s*:\s*([A-Za-z0-9.+_-]+)/i.exec(raw);
  if (spdxHeader) {
    const id = spdxHeader[1].trim();
    const ev = evaluateSpdxExpression(id, DEFAULT_LICENSE_POLICY);
    if (ev.status === 'blocked') {
      return {
        status: 'blocked',
        license: scrubString(id, 64),
        reason: `Font sibling notice declares blocked SPDX license (${scrubString(id, 48)})`,
      };
    }
    if (ev.status === 'allowed' || /^OFL-1\.[01]$/i.test(id) || /^UFL-1\.0$/i.test(id)) {
      return { status: 'allowed', license: scrubString(id, 64), reason: 'Sibling permissive font license notice found' };
    }
  }
  if (/\bApache\s+License(?:,?\s*Version\s+2\.0)?\b|\bApache-2\.0\b/i.test(raw)) {
    return { status: 'allowed', license: 'Apache-2.0', reason: 'Sibling Apache-2.0 license notice found' };
  }
  if (/\bMIT\s+License\b|Permission is hereby granted,\s+free of charge/i.test(raw)) {
    return { status: 'allowed', license: 'MIT', reason: 'Sibling MIT license notice found' };
  }
  if (/\bBSD[- ]?[23][- ]?Clause\b|Redistribution and use in source and binary forms/i.test(raw)) {
    return { status: 'allowed', license: 'BSD-3-Clause', reason: 'Sibling BSD license notice found' };
  }
  if (/\bCC0[- ]?1\.0\b|\bCC-BY-4\.0\b|\bUbuntu\s+Font\s+Licen[cs]e\b|\bIPA\s+Font\s+License\b/i.test(raw)) {
    return { status: 'allowed', license: 'Permissive-Font', reason: 'Sibling permissive font license notice found' };
  }

  // All Rights Reserved with no permissive grant in a LICENSE/NOTICE file is a commercial risk.
  if (/\bAll\s+Rights\s+Reserved\b/i.test(raw) && !/\b(?:MIT|Apache|BSD|OFL|Open\s+Font|ISC|CC0|Public\s+Domain)\b/i.test(raw)) {
    return {
      status: 'blocked',
      license: 'UNLICENSED',
      reason: 'Font sibling notice states All Rights Reserved without a permissive/OFL license grant',
    };
  }

  return null;
}

function inspectFontDirectoryNotices(dirPath, absRoot, dirEntries, cache) {
  if (cache.has(dirPath)) return cache.get(dirPath);

  let bestAllowed = null;
  let blockedHit = null;

  for (const ent of dirEntries) {
    if (ent.isSymbolicLink() || !ent.isFile()) continue;
    if (!FONT_NOTICE_FILE_RE.test(ent.name)) continue;

    const full = path.join(dirPath, ent.name);
    const rel = toPosixRel(absRoot, full);
    try {
      const content = readRegularFileSafe(full, {
        maxBytes: MAX_FONT_NOTICE_BYTES,
        encoding: 'utf8',
        label: rel,
      });
      const classified = classifyFontNoticeText(content, ent.name);
      if (!classified) continue;
      if (classified.status === 'blocked') {
        blockedHit = { ...classified, noticeFile: rel };
        break;
      }
      if (classified.status === 'allowed' && !bestAllowed) {
        bestAllowed = { ...classified, noticeFile: rel };
      }
    } catch {
      // Unreadable, oversized, or symlinked notice is skipped safely.
    }
  }

  const result = blockedHit || bestAllowed || {
    status: 'missing-license',
    license: '(missing)',
    noticeFile: null,
    reason: 'Bundled font lacks a sibling OFL or permissive license notice',
  };
  cache.set(dirPath, result);
  return result;
}

function analyzeModelLicenseText(rawText, effectivePolicy) {
  const text = String(rawText || '');
  const restrictions = [];
  const addRestriction = (tag) => {
    if (!restrictions.includes(tag)) restrictions.push(tag);
  };

  // Extract explicit YAML frontmatter or key-value `license:` / `license_name:` fields first.
  const fmLicenseMatch = /^\s*(?:license|model_license|spdx)\s*:\s*["']?([^\n"'#]+)/im.exec(text);
  const fmLicenseNameMatch = /^\s*license_name\s*:\s*["']?([^\n"'#]+)/im.exec(text);
  const declaredExpr = fmLicenseMatch ? fmLicenseMatch[1].replace(/["']\s*$/, '').trim() : '';
  const declaredName = fmLicenseNameMatch ? fmLicenseNameMatch[1].replace(/["']\s*$/, '').trim() : '';
  const combinedDeclared = [declaredExpr, declaredName].filter(Boolean).join(' ');

  let primaryLicense = declaredExpr || declaredName || '';
  let mauThreshold = null;

  // 1. CC-BY-NC-* (NonCommercial Creative Commons)
  const ccByNcMatch = /\b(CC-BY-NC(?:-[A-Z0-9.-]+)?)\b/i.exec(text);
  if (ccByNcMatch) {
    const norm = ccByNcMatch[1].toUpperCase();
    addRestriction('CC-BY-NC');
    addRestriction('NonCommercial');
    primaryLicense = norm;
  }

  // 2. NonCommercial / Research-only cues
  if (
    /\bNon[-_ ]?Commercial\b/i.test(text) ||
    /\bfor\s+(?:non[- ]?commercial|research|academic)\s+(?:purposes?\s+)?only\b/i.test(text) ||
    /\bresearch[- ]only\s+license\b/i.test(text)
  ) {
    addRestriction('NonCommercial');
    if (!primaryLicense || /^other$/i.test(primaryLicense)) {
      primaryLicense = 'NonCommercial';
    }
  }

  // 3. RAIL-M / OpenRAIL / CreativeML-OpenRAIL-M use-based restrictions
  const railMatch = /\b((?:CreativeML[-_ ]?|BigScience[-_ ]?)?(?:Open)?RAIL(?:\+\+|-M(?:-[A-Za-z0-9.-]+)?|-D|-S|-AMS)?)\b/i.exec(text);
  if (railMatch) {
    addRestriction('RAIL-M');
    primaryLicense = 'RAIL-M';
  }

  // 4. Llama Community License & MAU threshold restrictions
  const llamaMatch =
    /\b(Llama[-_ ]?(?:[234](?:\.\d+)?[-_ ]?)?Community(?:\s+License)?)\b/i.exec(text) ||
    /\b(llama[-_ ]?[234](?:\.\d+)?)\b/i.exec(combinedDeclared);
  const mauMatch =
    /\b(\d+\s*(?:million|M)\s+monthly\s+active\s+users|MAU\s*(?:threshold|limit|cap)[^.\n]{0,40})\b/i.exec(text);
  if (llamaMatch || mauMatch) {
    if (llamaMatch) {
      addRestriction('Llama-Community');
      primaryLicense = 'Llama-Community';
    }
    addRestriction('MAU-threshold');
    mauThreshold = mauMatch
      ? scrubString(mauMatch[1].trim(), 48)
      : '700M MAU (Llama Community commercial threshold)';
    if (!primaryLicense || /^other$/i.test(primaryLicense)) {
      primaryLicense = 'Llama-Community';
    }
  }

  // 5. UNLICENSED / proprietary / All Rights Reserved
  if (
    /\bUNLICENSED\b/.test(text) ||
    /^\s*(?:license|model_license)\s*:\s*["']?unlicensed["']?\s*$/im.test(text) ||
    (/\bAll\s+Rights\s+Reserved\b/i.test(text) && !/\b(?:MIT|Apache-2\.0|Apache\s+License|BSD-[23]-Clause|CC0-1\.0|CC-BY-4\.0)\b/i.test(text))
  ) {
    addRestriction('UNLICENSED');
    if (!primaryLicense || /^other$/i.test(primaryLicense)) {
      primaryLicense = 'UNLICENSED';
    }
  }

  // 6. Viral copyleft in model card
  const copyleftMatch = /\b(AGPL-3\.0(?:-only|-or-later)?|GPL-[23]\.0(?:-only|-or-later)?|SSPL-1\.0|BUSL-1\.1)\b/i.exec(text);
  if (copyleftMatch) {
    addRestriction('copyleft-blocked');
    if (!primaryLicense || /^other$/i.test(primaryLicense)) {
      primaryLicense = copyleftMatch[1];
    }
  }

  // If any explicit restriction triggered, mark blocked directly.
  if (restrictions.length > 0) {
    const evalToken = primaryLicense || restrictions[0];
    return {
      status: 'blocked',
      detectedLicense: scrubString(evalToken, 64),
      restrictions,
      mauThreshold,
      reason: mauThreshold
        ? `Restricted ML model license "${scrubString(evalToken, 48)}" (${mauThreshold})`
        : `Restricted ML model license "${scrubString(evalToken, 48)}" (${restrictions.join(', ')})`,
    };
  }

  // Evaluate declared license via `hooks/scanner.js` `evaluateSpdxExpression`.
  if (declaredExpr) {
    if (/^(?:other|custom|proprietary|none)$/i.test(declaredExpr)) {
      return {
        status: 'blocked',
        detectedLicense: scrubString(declaredExpr.toUpperCase() === 'NONE' ? 'UNLICENSED' : declaredExpr, 64),
        restrictions: ['UNLICENSED'],
        mauThreshold: null,
        reason: `Unverified/custom ML model license "${scrubString(declaredExpr, 48)}" requires explicit commercial rights review`,
      };
    }
    const ev = evaluateSpdxExpression(declaredExpr, effectivePolicy);
    if (ev.status === 'blocked') {
      return {
        status: 'blocked',
        detectedLicense: scrubString(declaredExpr, 64),
        restrictions: ['policy-blocked'],
        mauThreshold: null,
        reason: `Blocked ML model license "${scrubString(declaredExpr, 48)}"`,
      };
    }
    if (ev.status === 'reviewRequired') {
      return {
        status: 'reviewRequired',
        detectedLicense: scrubString(declaredExpr, 64),
        restrictions: ['weak-copyleft'],
        mauThreshold: null,
        reason: `Weak-copyleft ML model license "${scrubString(declaredExpr, 48)}" requires review`,
      };
    }
    if (ev.status === 'allowed') {
      return {
        status: 'allowed',
        detectedLicense: scrubString(declaredExpr, 64),
        restrictions: [],
        mauThreshold: null,
        reason: `Permissive ML model license "${scrubString(declaredExpr, 48)}"`,
      };
    }
  }

  // Fallback permissive cue in body text (e.g. LICENSE or MODEL_CARD.md prose).
  const permissiveMatch = /\b(Apache-2\.0|Apache\s+License,?\s*Version\s+2\.0|MIT\s+License|BSD-3-Clause|BSD-2-Clause|CC0-1\.0|CC-BY-4\.0)\b/i.exec(text);
  if (permissiveMatch) {
    return {
      status: 'allowed',
      detectedLicense: scrubString(permissiveMatch[1], 64),
      restrictions: [],
      mauThreshold: null,
      reason: 'Permissive ML model license notice found',
    };
  }

  return {
    status: 'missing-license',
    detectedLicense: '(missing)',
    restrictions: [],
    mauThreshold: null,
    reason: 'ML model manifest lacks a verifiable SPDX or commercial license declaration',
  };
}

function analyzeModelConfigJson(rawText, isModelContext, effectivePolicy) {
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return null;
  }
  if (!isPlainObject(parsed)) return null;

  const keys = Object.keys(parsed);
  const looksLikeMlConfig = isModelContext || keys.some((k) => ML_CONFIG_KEY_SET.has(k));
  if (!looksLikeMlConfig) return null;

  const licenseFields = [];
  for (const field of ['license', 'license_name', 'model_license', 'spdx', 'license_id', 'license_restrictions', 'license_link']) {
    if (typeof parsed[field] === 'string' && parsed[field].trim()) {
      licenseFields.push(`${field}: ${parsed[field].trim()}`);
    }
  }

  if (licenseFields.length === 0) {
    // Only flag config.json without license if there is no explicit license field and we shouldn't
    // falsely flag standard HuggingFace config.json files that rely on sibling MODEL_CARD.md.
    return { isMlConfig: true, hasLicenseInfo: false };
  }

  const analysis = analyzeModelLicenseText(licenseFields.join('\n'), effectivePolicy);
  return {
    isMlConfig: true,
    hasLicenseInfo: true,
    ...analysis,
  };
}

function isModelDirectoryPath(relPosix) {
  const segments = relPosix.split('/').map((s) => s.toLowerCase());
  return segments.some((seg) => MODEL_DIR_NAMES.has(seg));
}

function scanBundledFontsAndModels(absRoot, options = {}) {
  const includeTests = Boolean(options.includeTests);
  const maxFiles = Math.max(100, Number(options.maxFiles) || MAX_ASSET_WALK_FILES);
  const maxDirs = Math.max(50, Number(options.maxDirs) || MAX_ASSET_WALK_DIRS);
  const maxDepth = Math.max(1, Number(options.maxDepth) || MAX_ASSET_WALK_DEPTH);
  const env = options.env || process.env;
  const ledger = !options.licensePolicy ? readLedger(absRoot, env) : null;
  const effectivePolicy = options.licensePolicy || (ledger && ledger.licensePolicy) || DEFAULT_LICENSE_POLICY;

  const fontItems = [];
  const fontNoticeCache = new Map();
  const modelManifestFindings = [];
  const weightFiles = [];
  const dirModelStatus = new Map(); // dirPath -> { status, detectedLicense, sourceFile }

  let filesWalked = 0;
  let dirsWalked = 0;
  let walkTruncated = false;

  const setDirModelStatus = (dirPath, statusObj) => {
    const rank = (s) => (s === 'blocked' ? 3 : s === 'reviewRequired' ? 2 : s === 'allowed' ? 1 : 0);
    const prev = dirModelStatus.get(dirPath);
    if (!prev || rank(statusObj.status) > rank(prev.status)) {
      dirModelStatus.set(dirPath, statusObj);
    }
  };

  const walk = (dir, depth) => {
    if (depth > maxDepth || filesWalked >= maxFiles || dirsWalked >= maxDirs) {
      walkTruncated = true;
      return;
    }
    dirsWalked += 1;

    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    const dirRel = toPosixRel(absRoot, dir);
    const dirHasWeightOrCard = entries.some((ent) => {
      if (ent.isSymbolicLink() || !ent.isFile()) return false;
      const ext = path.extname(ent.name).toLowerCase();
      return (
        ML_WEIGHT_EXT_SET.has(ext) ||
        MODEL_CARD_FILE_RE.test(ent.name) ||
        ent.name === 'tokenizer.json' ||
        ent.name === 'tokenizer_config.json' ||
        ent.name === 'model.safetensors.index.json'
      );
    });
    const inModelDir = dirHasWeightOrCard || (dirRel !== '' && isModelDirectoryPath(dirRel));

    const subdirs = [];

    for (const ent of entries) {
      if (filesWalked >= maxFiles) {
        walkTruncated = true;
        break;
      }
      if (ent.isSymbolicLink()) continue;

      const full = path.join(dir, ent.name);
      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;

      if (st.isDirectory()) {
        const lowerDir = ent.name.toLowerCase();
        if (ASSET_SKIP_DIRS.has(lowerDir)) continue;
        if (!includeTests && TEST_DIR_NAMES.has(lowerDir)) continue;
        subdirs.push(full);
        continue;
      }
      if (!st.isFile()) continue;

      filesWalked += 1;
      const rel = toPosixRel(absRoot, full);
      const ext = path.extname(ent.name).toLowerCase();

      // A. Bundled font files (`.woff2`, `.ttf`, `.otf`)
      if (FONT_EXT_SET.has(ext)) {
        const notice = inspectFontDirectoryNotices(dir, absRoot, entries, fontNoticeCache);
        fontItems.push({
          file: scrubString(rel, 160),
          format: ext.slice(1),
          status: notice.status,
          detectedLicense: notice.license,
          noticeFile: notice.noticeFile ? scrubString(notice.noticeFile, 160) : null,
          reason: notice.reason,
        });
        continue;
      }

      // B. ML Weight Binary Artifacts (`.safetensors`, `.gguf`, `.onnx`) — never read binary body!
      if (ML_WEIGHT_EXT_SET.has(ext)) {
        weightFiles.push({
          dir,
          file: scrubString(rel, 160),
          format: ext.slice(1),
          sizeBytes: st.size,
        });
        continue;
      }

      // C. Explicit `MODEL_CARD.md` (anywhere in bounded walk)
      if (MODEL_CARD_FILE_RE.test(ent.name)) {
        try {
          const text = readRegularFileSafe(full, {
            maxBytes: MAX_MANIFEST_READ_BYTES,
            encoding: 'utf8',
            label: rel,
          });
          const analysis = analyzeModelLicenseText(text, effectivePolicy);
          setDirModelStatus(dir, { ...analysis, sourceFile: rel });
          modelManifestFindings.push({
            file: scrubString(rel, 160),
            artifactType: 'model-card',
            status: analysis.status,
            detectedLicense: analysis.detectedLicense,
            restrictions: analysis.restrictions,
            ...(analysis.mauThreshold ? { mauThreshold: analysis.mauThreshold } : {}),
            reason: analysis.reason,
          });
        } catch {
          // Oversized or unreadable manifest skipped safely.
        }
        continue;
      }

      // D. `config.json` (inspected when ML model context or ML schema keys match)
      if (ent.name.toLowerCase() === 'config.json') {
        try {
          const text = readRegularFileSafe(full, {
            maxBytes: MAX_MANIFEST_READ_BYTES,
            encoding: 'utf8',
            label: rel,
          });
          const analysis = analyzeModelConfigJson(text, inModelDir, effectivePolicy);
          if (analysis && analysis.isMlConfig && analysis.hasLicenseInfo) {
            setDirModelStatus(dir, { ...analysis, sourceFile: rel });
            modelManifestFindings.push({
              file: scrubString(rel, 160),
              artifactType: 'model-config',
              status: analysis.status,
              detectedLicense: analysis.detectedLicense,
              restrictions: analysis.restrictions,
              ...(analysis.mauThreshold ? { mauThreshold: analysis.mauThreshold } : {}),
              reason: analysis.reason,
            });
          }
        } catch {
          // Skip invalid/oversized config.json
        }
        continue;
      }

      // E. Sibling `README.md` or `LICENSE*` inside an ML model directory
      if (inModelDir && (/^readme(?:\.(?:md|txt))?$/i.test(ent.name) || LICENSE_FILE_RE.test(ent.name))) {
        try {
          const text = readRegularFileSafe(full, {
            maxBytes: MAX_MANIFEST_READ_BYTES,
            encoding: 'utf8',
            label: rel,
          });
          const analysis = analyzeModelLicenseText(text, effectivePolicy);
          if (analysis.status !== 'missing-license') {
            setDirModelStatus(dir, { ...analysis, sourceFile: rel });
            if (analysis.status === 'blocked' || analysis.status === 'reviewRequired') {
              modelManifestFindings.push({
                file: scrubString(rel, 160),
                artifactType: LICENSE_FILE_RE.test(ent.name) ? 'model-license' : 'model-readme',
                status: analysis.status,
                detectedLicense: analysis.detectedLicense,
                restrictions: analysis.restrictions,
                ...(analysis.mauThreshold ? { mauThreshold: analysis.mauThreshold } : {}),
                reason: analysis.reason,
              });
            }
          }
        } catch {
          // Skip safely
        }
      }
    }

    for (const subdir of subdirs) {
      walk(subdir, depth + 1);
    }
  };

  walk(absRoot, 0);

  // Reconcile binary ML weight files against sibling directory model card/config/license status.
  const modelItems = [...modelManifestFindings];
  for (const wf of weightFiles) {
    const siblingStatus = dirModelStatus.get(wf.dir);
    if (!siblingStatus || siblingStatus.status === 'missing-license') {
      modelItems.push({
        file: wf.file,
        artifactType: `weight:${wf.format}`,
        status: 'missing-license',
        detectedLicense: '(missing)',
        restrictions: [],
        reason: `ML weight artifact (${wf.format}) lacks a sibling MODEL_CARD.md, LICENSE, or config.json license declaration`,
      });
    } else if (siblingStatus.status === 'allowed') {
      modelItems.push({
        file: wf.file,
        artifactType: `weight:${wf.format}`,
        status: 'allowed',
        detectedLicense: siblingStatus.detectedLicense,
        restrictions: [],
        manifestFile: scrubString(siblingStatus.sourceFile, 160),
        reason: `Covered by sibling manifest (${scrubString(siblingStatus.sourceFile, 96)})`,
      });
    }
    // Note: If siblingStatus is `blocked` or `reviewRequired`, the manifest finding itself already
    // surfaced the restriction; avoid emitting a false `missing-license` warning for the weight file.
  }

  // Deduplicate and sort font and model items deterministically.
  const fontsBlocked = fontItems.filter((f) => f.status === 'blocked');
  const fontsMissing = fontItems.filter((f) => f.status === 'missing-license');
  const fontsAllowed = fontItems.filter((f) => f.status === 'allowed').length;

  const modelsBlocked = modelItems.filter((m) => m.status === 'blocked');
  const modelsReview = modelItems.filter((m) => m.status === 'reviewRequired');
  const modelsMissing = modelItems.filter((m) => m.status === 'missing-license');
  const modelsAllowed = modelItems.filter((m) => m.status === 'allowed').length;

  const findings = [];
  for (const f of fontsBlocked) {
    findings.push({
      severity: 'BLOCK',
      kind: 'font-license-restricted',
      file: f.file,
      license: f.detectedLicense,
      message: `${f.file}: ${f.reason}`,
    });
  }
  for (const m of modelsBlocked) {
    findings.push({
      severity: 'BLOCK',
      kind: 'model-license-restricted',
      file: m.file,
      license: m.detectedLicense,
      restrictions: m.restrictions,
      ...(m.mauThreshold ? { mauThreshold: m.mauThreshold } : {}),
      message: `${m.file}: ${m.reason}`,
    });
  }
  for (const m of modelsReview) {
    findings.push({
      severity: 'WARN',
      kind: 'model-license-review',
      file: m.file,
      license: m.detectedLicense,
      message: `${m.file}: ${m.reason}`,
    });
  }
  for (const f of fontsMissing) {
    findings.push({
      severity: 'WARN',
      kind: 'font-missing-license',
      file: f.file,
      license: '(missing)',
      message: `${f.file}: ${f.reason}`,
    });
  }
  for (const m of modelsMissing) {
    findings.push({
      severity: 'WARN',
      kind: 'model-missing-license',
      file: m.file,
      license: '(missing)',
      message: `${m.file}: ${m.reason}`,
    });
  }

  findings.sort((a, b) =>
    (SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]) ||
    a.kind.localeCompare(b.kind) ||
    a.file.localeCompare(b.file)
  );

  return {
    filesWalked,
    walkTruncated,
    fonts: {
      total: fontItems.length,
      allowed: fontsAllowed,
      blocked: fontsBlocked,
      missingLicense: fontsMissing,
    },
    models: {
      total: modelItems.length,
      allowed: modelsAllowed,
      blocked: modelsBlocked,
      reviewRequired: modelsReview,
      missingLicense: modelsMissing,
    },
    findings,
  };
}

// ---------------------------------------------------------------------------
// 4. Unified Audit Entrypoint, Artifact Offloading & <= 8 KiB Budgeting
// ---------------------------------------------------------------------------

function writeAuditArtifact(absRoot, report, options = {}) {
  const explicitOut = typeof options.outPath === 'string' && options.outPath.trim()
    ? options.outPath.trim()
    : null;
  if (!explicitOut && !options.saveArtifact) return null;

  let targetPath;
  if (explicitOut) {
    if (CONTROL_CHAR_RE.test(explicitOut)) {
      throw makeSafeError('INVALID_PATH', 'Refusing control characters in attribution audit output path');
    }
    targetPath = path.isAbsolute(explicitOut) ? path.resolve(explicitOut) : path.resolve(absRoot, explicitOut);
  } else {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    targetPath = path.join(absRoot, '.local', 'redline-audit', `attribution-audit-${stamp}.json`);
  }

  assertNoSymlinkAncestors(path.dirname(targetPath), 'attribution audit output directory');
  const existing = assertRealOrMissingNoSymlink(targetPath, 'attribution audit output file');
  if (existing && existing.isDirectory()) {
    throw makeSafeError('EISDIR', 'Attribution audit output path points to an existing directory');
  }

  const scrubbed = scrubValue(report);
  scrubbed.framing = REQUIRED_FRAMING;

  atomicWriteFileSafe(targetPath, JSON.stringify(scrubbed, null, 2) + '\n', {
    encoding: 'utf8',
    mode: 0o600,
    dirMode: 0o700,
    label: 'attribution audit artifact',
  });

  return formatSafeReportedPath(absRoot, targetPath);
}

function auditAttributions(options = {}) {
  const absRoot = path.resolve(options.root || process.cwd());
  const rootStat = assertRealOrMissingNoSymlink(absRoot, 'scan root');
  if (!rootStat || !rootStat.isDirectory()) {
    throw makeSafeError('INVALID_ROOT', 'Scan root does not exist or is not a directory');
  }

  const collected = collectDependenciesForAttribution(absRoot, {
    dependencies: options.dependencies,
    manifestsScanned: options.manifestsScanned,
    licensePolicy: options.licensePolicy,
  });

  const drift = checkAttributionDrift(absRoot, collected.dependencies, {
    licensePolicy: collected.effectivePolicy,
    hasDepInventory: collected.hasDepInventory,
  });

  const assets = scanBundledFontsAndModels(absRoot, {
    includeTests: options.includeTests,
    maxFiles: options.maxFiles,
    maxDirs: options.maxDirs,
    maxDepth: options.maxDepth,
    licensePolicy: collected.effectivePolicy,
  });

  let draftResult = null;
  if (options.generateAttributionsPath || options.saveDraft) {
    draftResult = generateAttributionsDraft({
      root: absRoot,
      dependencies: collected.dependencies,
      licensePolicy: collected.effectivePolicy,
      outPath: options.generateAttributionsPath,
      saveArtifact: Boolean(options.saveDraft && !options.generateAttributionsPath),
      projectName: options.projectName || path.basename(absRoot),
      includeAll: options.includeAll,
    });
  }

  // Assemble unified findings sorted deterministically (BLOCK -> WARN).
  const findings = [...assets.findings];

  if (drift.missingAttributionFile) {
    findings.push({
      severity: 'WARN',
      kind: 'missing-attribution-file',
      file: 'THIRD_PARTY_LICENSES.txt',
      message: `${drift.requiredCount} dependency(ies) require attribution (${ATTRIBUTION_REQUIRED_SPDX.join('/')}) with no THIRD_PARTY_LICENSES or NOTICE file present`,
    });
  }

  for (const dep of drift.missingFromAttribution) {
    findings.push({
      severity: 'WARN',
      kind: 'attribution-missing-entry',
      package: dep.name,
      ...(dep.version ? { version: dep.version } : {}),
      license: dep.expression,
      requiredLicenses: dep.requiredLicenses,
      message: `Missing attribution entry for ${dep.name}${dep.version ? ` (${dep.version})` : ''} [${dep.requiredLicenses.join(', ')}]`,
    });
  }

  for (const stale of drift.staleAttributionEntries) {
    findings.push({
      severity: 'WARN',
      kind: 'attribution-stale-entry',
      package: stale.name,
      file: stale.file,
      line: stale.line,
      message: `Stale attribution entry "${stale.name}" in ${stale.file}:${stale.line} not present in discovered dependencies`,
    });
  }

  for (const sym of drift.symlinkSkipped) {
    const safeSym = scrubString(sym, 160);
    findings.push({
      severity: 'WARN',
      kind: 'attribution-symlink-skipped',
      file: safeSym,
      message: `Refused to follow symlinked license/attribution file: ${safeSym}`,
    });
  }

  findings.sort((a, b) =>
    (SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]) ||
    a.kind.localeCompare(b.kind) ||
    String(a.file || a.package || '').localeCompare(String(b.file || b.package || ''))
  );

  const blockCount = findings.filter((f) => f.severity === 'BLOCK').length;
  const warnCount = findings.filter((f) => f.severity === 'WARN').length;
  const gate = blockCount > 0 ? 'FAIL' : (warnCount > 0 ? 'WARN' : 'PASS');

  const report = {
    ok: true,
    framing: REQUIRED_FRAMING,
    gate,
    summary: {
      totalDependencies: collected.dependencies.length,
      attributionRequired: drift.requiredCount,
      attributionCovered: drift.coveredCount,
      missingFromAttribution: drift.missingFromAttribution.length,
      staleAttributionEntries: drift.staleAttributionEntries.length,
      fontsTotal: assets.fonts.total,
      fontsBlocked: assets.fonts.blocked.length,
      fontsMissingLicense: assets.fonts.missingLicense.length,
      modelsTotal: assets.models.total,
      modelsBlocked: assets.models.blocked.length,
      modelsReviewRequired: assets.models.reviewRequired.length,
      modelsMissingLicense: assets.models.missingLicense.length,
      blockCount,
      warnCount,
      filesWalked: assets.filesWalked,
      walkTruncated: assets.walkTruncated,
    },
    drift: {
      hasLicense: drift.hasLicense,
      hasNotice: drift.hasNotice,
      hasThirdPartyLicenses: drift.hasThirdPartyLicenses,
      attributionFiles: drift.attributionFiles,
      missingAttributionFile: drift.missingAttributionFile,
      driftDetected: drift.driftDetected,
      missingFromAttribution: drift.missingFromAttribution,
      staleAttributionEntries: drift.staleAttributionEntries,
    },
    fonts: assets.fonts,
    models: assets.models,
    findings,
    draft: draftResult
      ? {
          writtenPath: draftResult.writtenPath,
          bytes: draftResult.bytes,
          packageCount: draftResult.packageCount,
        }
      : null,
    artifactPath: null,
    truncated: false,
  };

  report.artifactPath = writeAuditArtifact(absRoot, report, {
    outPath: options.outPath,
    saveArtifact: options.saveArtifact,
  });

  return report;
}

function formatCompactAttributionReport(report, maxBytes = MAX_OUTPUT_BYTES) {
  const budget = Math.max(512, Number(maxBytes) || MAX_OUTPUT_BYTES);
  const scrubbed = scrubValue(report);
  scrubbed.framing = REQUIRED_FRAMING;

  let json = JSON.stringify(scrubbed);
  if (Buffer.byteLength(json, 'utf8') <= budget) {
    return { payload: scrubbed, json, bytes: Buffer.byteLength(json, 'utf8') };
  }

  const tryFit = (obj) => {
    const s = JSON.stringify(obj);
    const b = Buffer.byteLength(s, 'utf8');
    return b <= budget ? { payload: obj, json: s, bytes: b } : null;
  };

  const base = {
    ...scrubbed,
    truncated: true,
    drift: isPlainObject(scrubbed.drift) ? { ...scrubbed.drift } : {},
    fonts: isPlainObject(scrubbed.fonts) ? { ...scrubbed.fonts } : {},
    models: isPlainObject(scrubbed.models) ? { ...scrubbed.models } : {},
    findings: Array.isArray(scrubbed.findings) ? [...scrubbed.findings] : [],
  };

  const trimNestedArray = (obj, containerKey, fieldKey) => {
    const container = containerKey ? obj[containerKey] : obj;
    const arr = container && Array.isArray(container[fieldKey]) ? container[fieldKey] : [];
    let lo = 0;
    let hi = arr.length;
    let best = null;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const next = containerKey
        ? { ...obj, [containerKey]: { ...container, [fieldKey]: arr.slice(0, mid) }, truncated: true }
        : { ...obj, [fieldKey]: arr.slice(0, mid), truncated: true };
      const fitted = tryFit(next);
      if (fitted) {
        best = fitted;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return best;
  };

  // Progressive trimming order: stale entries -> missing fonts/models -> missing attribution entries -> findings (keeping BLOCKs first).
  const trimPlan = [
    ['drift', 'staleAttributionEntries'],
    ['fonts', 'missingLicense'],
    ['models', 'missingLicense'],
    ['models', 'reviewRequired'],
    ['drift', 'missingFromAttribution'],
    ['fonts', 'blocked'],
    ['models', 'blocked'],
    [null, 'findings'],
  ];

  for (const [containerKey, fieldKey] of trimPlan) {
    const fitted = trimNestedArray(base, containerKey, fieldKey);
    if (fitted) return fitted;
    if (containerKey && isPlainObject(base[containerKey])) {
      base[containerKey][fieldKey] = [];
    } else if (!containerKey) {
      base[fieldKey] = [];
    }
  }

  // Guaranteed minimal under-budget fallback envelope.
  const isFailure = scrubbed.ok === false;
  const minimal = {
    ok: !isFailure,
    framing: REQUIRED_FRAMING,
    gate: clampUtf8(String(scrubbed.gate || (isFailure ? 'FAIL' : 'WARN')), 16),
    ...(isFailure && typeof scrubbed.errorCode === 'string'
      ? { errorCode: clampUtf8(scrubbed.errorCode, 40) }
      : {}),
    ...(isFailure && typeof scrubbed.error === 'string'
      ? { error: clampUtf8(scrubbed.error, 120) }
      : {}),
    summary: isPlainObject(scrubbed.summary) ? scrubbed.summary : {},
    draft: scrubbed.draft || null,
    artifactPath: typeof scrubbed.artifactPath === 'string' ? clampUtf8(scrubbed.artifactPath, 96) : null,
    truncated: true,
  };
  const minJson = JSON.stringify(minimal);
  if (Buffer.byteLength(minJson, 'utf8') <= budget) {
    return { payload: minimal, json: minJson, bytes: Buffer.byteLength(minJson, 'utf8') };
  }

  const bare = {
    ok: !isFailure,
    framing: REQUIRED_FRAMING,
    gate: minimal.gate,
    ...(isFailure && minimal.errorCode ? { errorCode: minimal.errorCode } : {}),
    truncated: true,
  };
  const bareJson = JSON.stringify(bare);
  return { payload: bare, json: bareJson, bytes: Buffer.byteLength(bareJson, 'utf8') };
}

function buildToonAttributionPayload(report) {
  const scrubbed = scrubValue(report || {});
  scrubbed.framing = REQUIRED_FRAMING;

  const normFontRow = (f) => ({
    file: String((f && f.file) || ''),
    status: String((f && f.status) || ''),
    license: String((f && f.detectedLicense) || ''),
    reason: String((f && f.reason) || ''),
  });
  const normModelRow = (m) => ({
    file: String((m && m.file) || ''),
    artifactType: String((m && m.artifactType) || ''),
    status: String((m && m.status) || ''),
    license: String((m && m.detectedLicense) || ''),
    restrictions: Array.isArray(m && m.restrictions) ? m.restrictions.join('|') : '',
    reason: String((m && m.reason) || ''),
  });

  const out = { ...scrubbed };
  if (isPlainObject(scrubbed.drift)) {
    out.drift = {
      ...scrubbed.drift,
      missingFromAttribution: Array.isArray(scrubbed.drift.missingFromAttribution)
        ? scrubbed.drift.missingFromAttribution.map((d) => ({
            name: String((d && d.name) || ''),
            version: String((d && d.version) || ''),
            expression: String((d && d.expression) || ''),
            requiredLicenses: Array.isArray(d && d.requiredLicenses) ? d.requiredLicenses.join('|') : '',
            source: String((d && d.source) || ''),
          }))
        : [],
      staleAttributionEntries: Array.isArray(scrubbed.drift.staleAttributionEntries)
        ? scrubbed.drift.staleAttributionEntries.map((s) => ({
            name: String((s && s.name) || ''),
            version: String((s && s.version) || ''),
            license: String((s && s.license) || ''),
            file: String((s && s.file) || ''),
            line: Number((s && s.line) || 0),
          }))
        : [],
    };
  }
  if (isPlainObject(scrubbed.fonts)) {
    out.fonts = {
      ...scrubbed.fonts,
      blocked: Array.isArray(scrubbed.fonts.blocked) ? scrubbed.fonts.blocked.map(normFontRow) : [],
      missingLicense: Array.isArray(scrubbed.fonts.missingLicense) ? scrubbed.fonts.missingLicense.map(normFontRow) : [],
    };
  }
  if (isPlainObject(scrubbed.models)) {
    out.models = {
      ...scrubbed.models,
      blocked: Array.isArray(scrubbed.models.blocked) ? scrubbed.models.blocked.map(normModelRow) : [],
      reviewRequired: Array.isArray(scrubbed.models.reviewRequired) ? scrubbed.models.reviewRequired.map(normModelRow) : [],
      missingLicense: Array.isArray(scrubbed.models.missingLicense) ? scrubbed.models.missingLicense.map(normModelRow) : [],
    };
  }
  if (Array.isArray(scrubbed.findings)) {
    out.findings = scrubbed.findings.map((f) => ({
      severity: String((f && f.severity) || 'WARN'),
      kind: String((f && f.kind) || ''),
      target: String((f && (f.file || f.package)) || ''),
      license: String((f && f.license) || ''),
      message: String((f && f.message) || ''),
    }));
  }
  return out;
}

function formatToonAttributionReport(report, maxBytes = MAX_OUTPUT_BYTES - 1) {
  const budget = Math.max(64, Number(maxBytes) || (MAX_OUTPUT_BYTES - 1));
  const payload = buildToonAttributionPayload(report);
  const toon = capToonPayload(payload, budget);
  return { payload, toon, bytes: Buffer.byteLength(toon, 'utf8') };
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
    includeTests: false,
    generateAttributionsPath: null,
    outPath: null,
    saveArtifact: false,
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
    } else if (a === '--include-tests') {
      opts.includeTests = true;
    } else if (a === '--save-artifact') {
      opts.saveArtifact = true;
    } else if (a === '--root') {
      opts.root = requireFlagValue(argv, i, '--root');
      i += 1;
    } else if (a.startsWith('--root=')) {
      const val = a.slice('--root='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --root');
      opts.root = val;
    } else if (a === '--generate-attributions') {
      opts.generateAttributionsPath = requireFlagValue(argv, i, '--generate-attributions');
      i += 1;
    } else if (a.startsWith('--generate-attributions=')) {
      const val = a.slice('--generate-attributions='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --generate-attributions');
      opts.generateAttributionsPath = val;
    } else if (a === '--out') {
      opts.outPath = requireFlagValue(argv, i, '--out');
      i += 1;
    } else if (a.startsWith('--out=')) {
      const val = a.slice('--out='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --out');
      opts.outPath = val;
    } else {
      throw makeSafeError('CLI_INVALID_ARGS', `Unknown option: ${scrubString(a, 64)}`);
    }
  }

  return opts;
}

function printUsage() {
  console.log([
    'RedLine Attribution Drift Verifier & Bundled Font / ML Model License Scanner',
    `Framing: ${REQUIRED_FRAMING} (pre-flight risk readiness only — not formal legal counsel).`,
    '',
    'Usage: node engine/attribution-audit.js [options]',
    '',
    'Options:',
    '  --root <dir>                      Target repository root (default: cwd)',
    '  --include-tests                   Include test/fixture directories in asset walk',
    '  --generate-attributions <path>    Write sorted THIRD_PARTY_LICENSES draft atomically (symlink-safe)',
    '  --save-artifact                   Write full JSON report to .local/redline-audit/',
    '  --out <path>                      Write full JSON report to an explicit path (symlink-safe)',
    '  --json                            Emit compact JSON strictly capped <= 8 KiB',
    '  --format <json|toon>              Emit structured stdout receipt (json or TOON, strictly capped <= 8 KiB)',
    '  --toon                            Shorthand for --format toon',
    '  -h, --help                        Show this help text',
  ].join('\n'));
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[redline-attribution-audit] ${err.message}`);
    process.exit(2);
  }

  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  // Reserve 1 byte for console.log trailing newline so stdout stays strictly <= 8192 bytes.
  const cliMaxBytes = (opts.format === 'json' || opts.format === 'toon') ? MAX_OUTPUT_BYTES - 1 : MAX_OUTPUT_BYTES;

  try {
    const report = auditAttributions({
      root: opts.root,
      includeTests: opts.includeTests,
      generateAttributionsPath: opts.generateAttributionsPath,
      outPath: opts.outPath,
      saveArtifact: opts.saveArtifact,
    });

    if (opts.format === 'toon') {
      const toonOut = formatToonAttributionReport(report, cliMaxBytes);
      console.log(toonOut.toon);
    } else if (opts.json || opts.format === 'json') {
      const compact = formatCompactAttributionReport(report, cliMaxBytes);
      console.log(compact.json);
    } else {
      const s = report.summary;
      const lines = [
        `RedLine Attribution Audit [${report.gate}] deps=${s.totalDependencies} ` +
          `attr=${s.attributionCovered}/${s.attributionRequired} (missing=${s.missingFromAttribution} stale=${s.staleAttributionEntries}) ` +
          `fonts=${s.fontsTotal} (block=${s.fontsBlocked} missing=${s.fontsMissingLicense}) ` +
          `models=${s.modelsTotal} (block=${s.modelsBlocked} review=${s.modelsReviewRequired} missing=${s.modelsMissingLicense})`,
        `Framing: ${REQUIRED_FRAMING}`,
      ];
      if (report.draft && report.draft.writtenPath) {
        lines.push(scrubString(`  [DRAFT] ${report.draft.writtenPath} (${report.draft.packageCount} packages, ${report.draft.bytes} B)`, 240));
      }
      for (const f of report.findings.slice(0, 12)) {
        lines.push(scrubString(`  [${f.severity}] ${f.kind}: ${f.message}`, 240));
      }
      console.log(clampUtf8(lines.join('\n'), MAX_OUTPUT_BYTES - 1));
    }
  } catch (err) {
    const code = (err && err.code) || 'ATTRIBUTION_AUDIT_ERROR';
    const cleanMsg = scrubString((err && err.message) || String(err), 200);
    const errPayload = {
      ok: false,
      framing: REQUIRED_FRAMING,
      gate: 'FAIL',
      errorCode: code,
      error: cleanMsg,
    };
    if (opts.format === 'toon') {
      const errOut = formatToonAttributionReport(errPayload, cliMaxBytes);
      console.log(errOut.toon);
    } else if (opts.json || opts.format === 'json') {
      const errOut = formatCompactAttributionReport(errPayload, cliMaxBytes);
      console.log(errOut.json);
    } else {
      console.error(`[redline-attribution-audit] ${code}: ${cleanMsg}`);
    }
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  MAX_OUTPUT_BYTES,
  MAX_ATTRIBUTION_FILE_BYTES,
  MAX_MANIFEST_READ_BYTES,
  MAX_ASSET_WALK_FILES,
  MAX_ASSET_WALK_DIRS,
  MAX_ASSET_WALK_DEPTH,
  ATTRIBUTION_REQUIRED_SPDX,
  FONT_EXTENSIONS,
  ML_WEIGHT_EXTENSIONS,
  findAttributionFiles,
  parseAttributionFile,
  checkAttributionDrift,
  renderAttributionsDraft,
  generateAttributionsDraft,
  classifyFontNoticeText,
  analyzeModelLicenseText,
  analyzeModelConfigJson,
  scanBundledFontsAndModels,
  auditAttributions,
  formatCompactAttributionReport,
  buildToonAttributionPayload,
  formatToonAttributionReport,
  parseCliArgs,
};
