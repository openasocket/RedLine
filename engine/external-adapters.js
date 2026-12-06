'use strict';
// Opt-in, Read-Only External Lookup Adapters (`engine/external-adapters.js`):
//   1. ClearlyDefined (`GET https://api.clearlydefined.io/definitions/...`)
//      Enriches ONLY unknown/ambiguous SPDX license entries with declared/discovered SPDX,
//      attribution parties, and curation scores.
//   2. OSV.dev (`POST https://api.osv.dev/v1/querybatch` or `/v1/query`)
//      Enriches dependency records with CVE/GHSA/RUSTSEC advisory IDs and severity summaries.
//
// Security, Enclave & Context-Budget Invariants:
//   - Zero external npm dependencies (Node >=18 built-ins only); accepts injectable `fetchFn`
//     for 100% hermetic unit/adversarial testing.
//   - Offline-first: callers must explicitly opt in (`--online`).
//   - Compartment Wall / Enclave Gate (`resolveEnclaveState`): automatically disables all
//     network calls whenever `--enclave` / `enclave: true`, `REDLINE_ENCLAVE=1`,
//     `CREW_ENCLAVE=1`, or `.redline.json` regulated `compartment.tier` (`cmmc`, `finsec`,
//     `hipaa`) is active. Never allows `enclave: false` to override env or compartment locks.
//   - Strict HTTPS host allowlist (`api.clearlydefined.io`, `api.osv.dev` only): rejects
//     non-HTTPS schemes, embedded credentials, non-443 ports, private/loopback/link-local
//     IPs, redirects (`redirect: 'error'` + 3xx / `response.redirected` / `response.url` checks).
//   - Strict timeout (`<= 8000ms`) and bounded response reads (`<= 512 KiB` raw body).
//   - Untrusted Data Fencing (`fenceExternalPayload`): strips ANSI/bidi/control sequences,
//     neutralizes nested `<untrusted_external_human_data>` tags and `[CREW-*]`/`[REDLINE-*]`
//     wire-tag smuggling, scrubs secrets via `hooks/ledger.js`, wraps untrusted text in
//     `<untrusted_external_human_data source="..." untrusted_data="true">...</untrusted_external_human_data>`,
//     and caps default output at `<= 8192` UTF-8 bytes (hard ceiling `<= 16384`).
//   - Never mutates `.redline.json` or `$CREW_CONFIG_DIR`.

const fs = require('node:fs');
const path = require('node:path');

const {
  isPlainObject,
  makeSafeError,
} = require('../lib/fs-safe');
const {
  REDLINE_FILE,
  REQUIRED_FRAMING,
  REGULATED_TIERS,
  findSensitiveMatch,
  sanitizeText,
  sanitizeSlug,
  readLedger,
} = require('../hooks/ledger');
const {
  MAX_QUERY_OUTPUT_BYTES,
  scrubString,
} = require('./datasets');

const MAX_OUTPUT_BYTES = Math.min(MAX_QUERY_OUTPUT_BYTES, 8192);
const HARD_MAX_FENCED_BYTES = 16384;
const DEFAULT_TIMEOUT_MS = 8000;
const MAX_TIMEOUT_MS = 8000;
const MIN_TIMEOUT_MS = 100;
const MAX_RAW_RESPONSE_BYTES = 512 * 1024; // 512 KiB max raw HTTP response body
const MAX_OSV_BATCH_SIZE = 50;
const MAX_OSV_REQUEST_BYTES = 32 * 1024;
const MAX_CLEARLYDEFINED_LOOKUPS = 25;
const MAX_JSON_DEPTH = 20;
const MAX_FENCED_FIELD_BYTES = 228; // Stays <= 240 even if passed through `scrubValue`

const FENCE_TAG = 'untrusted_external_human_data';
const ALLOWED_HOSTS = Object.freeze({
  clearlydefined: 'api.clearlydefined.io',
  osv: 'api.osv.dev',
});
const ALLOWED_HOST_SET = Object.freeze(new Set(Object.values(ALLOWED_HOSTS)));

const ALLOWED_SOURCES = Object.freeze(new Set(['clearlydefined', 'osv']));

const SEVERITY_RANK = Object.freeze({
  CRITICAL: 4,
  HIGH: 3,
  MODERATE: 2,
  MEDIUM: 2,
  LOW: 1,
  UNKNOWN: 0,
});

// Control, ANSI escape, and Unicode bidi/zero-width stripping patterns.
const ANSI_ESCAPE_RE = new RegExp(
  '\\x1b\\[[0-?]*[ -/]*[@-~]|' +
    '\\x1b\\][^\\x07\\x1b]*(?:\\x07|\\x1b\\\\)|' +
    '\\x1b[PX^_][\\s\\S]*?(?:\\x1b\\\\|$)|' +
    '\\x1b[@-Z\\\\-_]|' +
    '\\u009b[0-?]*[ -/]*[@-~]',
  'g'
);
const BIDI_AND_INVISIBLE_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\uFEFF\u200B-\u200D]/g;
const DISALLOWED_CTRL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g;

// Nested fence-tag & Crew/RedLine wire-tag smuggling neutralization patterns.
const FENCE_TAG_ANGLE_RE = /<\s*\/?\s*untrusted_external_human_data\b[^>]*>?/gi;
const FENCE_TAG_BARE_RE = /untrusted_external_human_data/gi;
const WIRE_TAG_FULL_RE = /\[\s*(?:CREW|REDLINE)\s*[-_]\s*[A-Za-z0-9_-]+[^\]]*\]?/gi;
const WIRE_TAG_PREFIX_RE = /\[\s*(?:CREW|REDLINE)\b/gi;

// Additional test-prefix secret scrubbing on top of `hooks/ledger.js` + `engine/datasets.js`.
const EXTRA_SECRET_RE = new RegExp(
  '\\b(?:sk|rk|pk)_test_[A-Za-z0-9]{16,}\\b|' +
    '\\b(?:glpat|sbp|hf)_[A-Za-z0-9_-]{16,}\\b',
  'g'
);

const SAFE_SEGMENT_RE = /^[^\x00-\x1f\x7f\\#?]+$/;
const SAFE_VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,95}$/;
const SAFE_ADVISORY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$/;
const IPV4_LITERAL_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const DECIMAL_OR_HEX_HOST_RE = /^(?:0x[0-9a-f]+|\d+)$/i;

const CLEARLYDEFINED_ECOSYSTEM_MAP = Object.freeze({
  npm: Object.freeze({ type: 'npm', provider: 'npmjs' }),
  npmjs: Object.freeze({ type: 'npm', provider: 'npmjs' }),
  node: Object.freeze({ type: 'npm', provider: 'npmjs' }),
  javascript: Object.freeze({ type: 'npm', provider: 'npmjs' }),
  crate: Object.freeze({ type: 'crate', provider: 'cratesio' }),
  crates: Object.freeze({ type: 'crate', provider: 'cratesio' }),
  'crates.io': Object.freeze({ type: 'crate', provider: 'cratesio' }),
  cratesio: Object.freeze({ type: 'crate', provider: 'cratesio' }),
  cargo: Object.freeze({ type: 'crate', provider: 'cratesio' }),
  rust: Object.freeze({ type: 'crate', provider: 'cratesio' }),
  pypi: Object.freeze({ type: 'pypi', provider: 'pypi' }),
  python: Object.freeze({ type: 'pypi', provider: 'pypi' }),
  pip: Object.freeze({ type: 'pypi', provider: 'pypi' }),
  go: Object.freeze({ type: 'go', provider: 'golang' }),
  golang: Object.freeze({ type: 'go', provider: 'golang' }),
  maven: Object.freeze({ type: 'maven', provider: 'mavencentral' }),
  mavencentral: Object.freeze({ type: 'maven', provider: 'mavencentral' }),
  java: Object.freeze({ type: 'maven', provider: 'mavencentral' }),
  nuget: Object.freeze({ type: 'nuget', provider: 'nuget' }),
  dotnet: Object.freeze({ type: 'nuget', provider: 'nuget' }),
});

const OSV_ECOSYSTEM_MAP = Object.freeze({
  npm: 'npm',
  npmjs: 'npm',
  node: 'npm',
  javascript: 'npm',
  crate: 'crates.io',
  crates: 'crates.io',
  'crates.io': 'crates.io',
  cratesio: 'crates.io',
  cargo: 'crates.io',
  rust: 'crates.io',
  pypi: 'PyPI',
  python: 'PyPI',
  pip: 'PyPI',
  go: 'Go',
  golang: 'Go',
  maven: 'Maven',
  mavencentral: 'Maven',
  java: 'Maven',
  nuget: 'NuGet',
  dotnet: 'NuGet',
});

// ---------------------------------------------------------------------------
// Generic Utilities
// ---------------------------------------------------------------------------

function clampUtf8(str, maxBytes) {
  if (typeof str !== 'string') return '';
  if (maxBytes <= 0) return '';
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

function isTruthyFlag(val) {
  if (val === true || val === 1) return true;
  const s = String(val === undefined || val === null ? '' : val).trim().toLowerCase();
  return s === '1' || s === 'true' || s === 'yes' || s === 'on';
}

function assertJsonDepth(value, maxDepth = MAX_JSON_DEPTH) {
  const stack = [{ node: value, depth: 0 }];
  while (stack.length > 0) {
    const { node, depth } = stack.pop();
    if (depth > maxDepth) {
      throw makeSafeError('ADAPTER_PARSE_ERROR', `External JSON nesting exceeds maximum depth (${maxDepth})`);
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

function normalizeTimeoutMs(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_TIMEOUT_MS;
  return Math.min(Math.max(Math.floor(n), MIN_TIMEOUT_MS), MAX_TIMEOUT_MS);
}

function normalizeByteBudget(raw, fallback = MAX_OUTPUT_BYTES) {
  const n = Number(raw);
  const chosen = Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
  return Math.min(Math.max(chosen, 256), HARD_MAX_FENCED_BYTES);
}

// ---------------------------------------------------------------------------
// 1. Enclave & Regulated Compartment Gate (`resolveEnclaveState`)
// ---------------------------------------------------------------------------

function resolveEnclaveState(options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const env = opts.env || process.env;
  const reasons = [];

  if (opts.enclave === true) {
    reasons.push('flag:--enclave');
  }
  if (env && isTruthyFlag(env.REDLINE_ENCLAVE)) {
    reasons.push('env:REDLINE_ENCLAVE');
  }
  if (env && isTruthyFlag(env.CREW_ENCLAVE)) {
    reasons.push('env:CREW_ENCLAVE');
  }

  let compartmentTier = 'commercial';
  let ledger = isPlainObject(opts.ledger) ? opts.ledger : null;

  if (!ledger && isPlainObject(opts.compartment)) {
    const directTier = String(opts.compartment.tier || '').trim().toLowerCase();
    if (directTier) compartmentTier = directTier;
  } else {
    if (!ledger && opts.root) {
      const absRoot = path.resolve(opts.root);
      ledger = readLedger(absRoot, env);
      if (!ledger) {
        // Fail closed if `.redline.json` exists on disk (including symlink) but could not be parsed safely.
        const sharedPath = path.join(absRoot, REDLINE_FILE);
        try {
          fs.lstatSync(sharedPath);
          reasons.push('ledger:unreadable');
          compartmentTier = 'unknown';
        } catch (err) {
          if (!err || err.code !== 'ENOENT') {
            reasons.push('ledger:unreadable');
            compartmentTier = 'unknown';
          }
        }
      }
    }
    if (ledger && isPlainObject(ledger.compartment)) {
      const tier = String(ledger.compartment.tier || '').trim().toLowerCase();
      if (tier) compartmentTier = tier;
    }
  }

  if (REGULATED_TIERS.has(compartmentTier)) {
    reasons.push(`compartment:${compartmentTier}`);
  }

  const enclave = reasons.length > 0;
  return {
    enclave,
    disabled: enclave,
    reason: enclave ? 'enclave-disabled' : null,
    reasons,
    compartmentTier,
  };
}

function buildEnclaveSkippedResult(adapterName, enclaveState) {
  return {
    ok: true,
    framing: REQUIRED_FRAMING,
    adapter: adapterName,
    skipped: true,
    reason: 'enclave-disabled',
    enclave: enclaveState,
    results: [],
    truncated: false,
  };
}

// ---------------------------------------------------------------------------
// 2. Strict HTTPS Host Allowlist & SSRF / Redirect Guard
// ---------------------------------------------------------------------------

function isDisallowedIpOrLocalHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase();
  if (!h) return true;
  if (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h.endsWith('.corp') ||
    h.endsWith('.lan') ||
    h.includes(':') ||
    h.startsWith('[') ||
    IPV4_LITERAL_RE.test(h) ||
    DECIMAL_OR_HEX_HOST_RE.test(h)
  ) {
    return true;
  }
  return false;
}

function assertAllowlistedUrl(rawUrl, expectedHost = null) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw makeSafeError('ADAPTER_URL_REJECTED', 'External adapter URL must be a non-empty string');
  }
  if (/[\x00-\x1f\x7f\s\\]/.test(rawUrl)) {
    throw makeSafeError('ADAPTER_URL_REJECTED', 'External adapter URL contains disallowed whitespace or control characters');
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw makeSafeError('ADAPTER_URL_REJECTED', 'Malformed external adapter URL');
  }

  if (parsed.protocol !== 'https:') {
    throw makeSafeError('ADAPTER_URL_REJECTED', `Non-HTTPS protocol rejected (${parsed.protocol})`);
  }
  if (parsed.username || parsed.password) {
    throw makeSafeError('ADAPTER_URL_REJECTED', 'Embedded URL credentials are prohibited');
  }
  if (parsed.port && parsed.port !== '443') {
    throw makeSafeError('ADAPTER_URL_REJECTED', `Non-standard HTTPS port rejected (${parsed.port})`);
  }

  const host = String(parsed.hostname || '').trim().toLowerCase();
  if (!host || host.endsWith('.') || isDisallowedIpOrLocalHost(host)) {
    throw makeSafeError('ADAPTER_URL_REJECTED', 'Local, private, IP-literal, or invalid host rejected');
  }
  if (!ALLOWED_HOST_SET.has(host)) {
    throw makeSafeError('ADAPTER_HOST_NOT_ALLOWLISTED', `Host "${scrubString(host, 64)}" is not on the strict RedLine allowlist`);
  }
  if (expectedHost && host !== String(expectedHost).toLowerCase()) {
    throw makeSafeError('ADAPTER_HOST_MISMATCH', `Host "${scrubString(host, 64)}" does not match expected adapter host`);
  }

  return parsed.toString();
}

async function readBoundedResponseText(response, maxBytes = MAX_RAW_RESPONSE_BYTES) {
  const cap = Math.max(1024, Math.min(Number(maxBytes) || MAX_RAW_RESPONSE_BYTES, 2 * 1024 * 1024));

  if (response && response.headers && typeof response.headers.get === 'function') {
    const clRaw = response.headers.get('content-length');
    if (clRaw !== null && clRaw !== undefined && String(clRaw).trim() !== '') {
      const cl = Number(clRaw);
      if (Number.isFinite(cl) && cl > cap) {
        throw makeSafeError('ADAPTER_RESPONSE_TOO_LARGE', `External response Content-Length exceeds ${cap} byte cap`);
      }
    }
  }

  // Prefer streaming reader when available to enforce byte limit without buffering unbounded bodies.
  if (response && response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
        total += buf.length;
        if (total > cap) {
          try {
            await reader.cancel();
          } catch {
            // ignore cancel error
          }
          throw makeSafeError('ADAPTER_RESPONSE_TOO_LARGE', `External response exceeded ${cap} byte cap`);
        }
        chunks.push(buf);
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {
        // ignore releaseLock error
      }
    }
    return Buffer.concat(chunks, total).toString('utf8');
  }

  if (response && typeof response.text === 'function') {
    const text = await response.text();
    const str = typeof text === 'string' ? text : '';
    if (Buffer.byteLength(str, 'utf8') > cap) {
      throw makeSafeError('ADAPTER_RESPONSE_TOO_LARGE', `External response exceeded ${cap} byte cap`);
    }
    return str;
  }

  if (response && typeof response.json === 'function') {
    const obj = await response.json();
    const str = JSON.stringify(obj);
    if (Buffer.byteLength(str, 'utf8') > cap) {
      throw makeSafeError('ADAPTER_RESPONSE_TOO_LARGE', `External response exceeded ${cap} byte cap`);
    }
    return str;
  }

  return '';
}

async function performAllowlistedFetch(rawUrl, fetchInit, options = {}) {
  const expectedHost = options.expectedHost || null;
  const safeUrl = assertAllowlistedUrl(rawUrl, expectedHost);
  const fetchFn = typeof options.fetchFn === 'function' ? options.fetchFn : globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    throw makeSafeError('ADAPTER_FETCH_UNAVAILABLE', 'Fetch implementation is unavailable in this Node runtime');
  }

  const timeoutMs = normalizeTimeoutMs(options.timeoutMs);
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(makeSafeError('ADAPTER_TIMEOUT', `External adapter request timed out after ${timeoutMs}ms`));
  }, timeoutMs);
  if (typeof timer.unref === 'function') timer.unref();

  try {
    const response = await fetchFn(safeUrl, {
      ...fetchInit,
      redirect: 'error',
      signal: controller.signal,
    });

    if (!response || typeof response !== 'object') {
      throw makeSafeError('ADAPTER_BAD_RESPONSE', 'External adapter returned empty response');
    }
    if (response.redirected === true) {
      throw makeSafeError('ADAPTER_REDIRECT_BLOCKED', 'Redirects are prohibited for external adapters');
    }
    const status = Number(response.status);
    if (Number.isFinite(status) && status >= 300 && status < 400) {
      throw makeSafeError('ADAPTER_REDIRECT_BLOCKED', `HTTP redirect status ${status} rejected`);
    }
    if (typeof response.url === 'string' && response.url.trim().length > 0) {
      assertAllowlistedUrl(response.url, expectedHost);
    }

    const bodyText = await readBoundedResponseText(response, options.maxResponseBytes || MAX_RAW_RESPONSE_BYTES);
    return {
      ok: typeof response.ok === 'boolean' ? response.ok : (status >= 200 && status < 300),
      status: Number.isFinite(status) ? status : 0,
      bodyText,
    };
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw makeSafeError('ADAPTER_TIMEOUT', `External adapter request timed out after ${timeoutMs}ms`);
    }
    if (err && typeof err.code === 'string' && err.code.startsWith('ADAPTER_')) {
      throw err;
    }
    throw makeSafeError(
      'ADAPTER_REQUEST_FAILED',
      scrubString((err && err.message) || 'External adapter request failed', 140)
    );
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// 3. Untrusted Data Fencing (`fenceExternalPayload`)
// ---------------------------------------------------------------------------

function sanitizeUntrustedText(raw, maxLen = HARD_MAX_FENCED_BYTES) {
  if (raw === null || raw === undefined) return '';
  let text = String(raw);

  // 1. Strip ANSI escape sequences, Unicode bidi/invisible controls, and C0/C1 control chars.
  text = text
    .replace(ANSI_ESCAPE_RE, ' ')
    .replace(BIDI_AND_INVISIBLE_RE, '')
    .replace(DISALLOWED_CTRL_RE, ' ')
    .replace(/[\r\n\t]+/g, ' ');

  // 2. Neutralize nested fence tags and `[CREW-*]` / `[REDLINE-*]` wire-tag smuggling in a
  //    bounded fixed-point loop so split/nested sequences cannot reassemble after one pass.
  for (let pass = 0; pass < 5; pass += 1) {
    const prev = text;
    text = text
      .replace(FENCE_TAG_ANGLE_RE, '[neutralized-fence-tag]')
      .replace(FENCE_TAG_BARE_RE, '[neutralized-fence-tag]')
      .replace(WIRE_TAG_FULL_RE, '[neutralized-wire-tag]')
      .replace(WIRE_TAG_PREFIX_RE, '(neutralized-wire-tag');
    if (text === prev) break;
  }

  // 3. Scrub secrets, URLs, IPs, emails, internal hostnames, and local paths via `hooks/ledger.js`
  //    and `engine/datasets.js` plus test-key prefixes.
  const limit = Math.max(64, Math.min(Number(maxLen) || HARD_MAX_FENCED_BYTES, HARD_MAX_FENCED_BYTES));
  text = text.replace(EXTRA_SECRET_RE, '[redacted]');
  text = sanitizeText(text, limit);
  text = scrubString(text, limit);

  // 4. Final defense-in-depth pass in case scrubbing concatenated adjacent tokens.
  text = text
    .replace(FENCE_TAG_ANGLE_RE, '[neutralized-fence-tag]')
    .replace(FENCE_TAG_BARE_RE, '[neutralized-fence-tag]')
    .replace(WIRE_TAG_FULL_RE, '[neutralized-wire-tag]')
    .replace(WIRE_TAG_PREFIX_RE, '(neutralized-wire-tag');

  // Catch any residual base64-encoded sensitive values via `hooks/ledger.js`.
  if (findSensitiveMatch(text)) {
    text = text
      .split(/\s+/)
      .map((tok) => (findSensitiveMatch(tok) ? '[redacted]' : tok))
      .join(' ');
    if (findSensitiveMatch(text)) {
      text = '[redacted]';
    }
  }

  return text.replace(/\s{2,}/g, ' ').trim();
}

function sanitizeUntrustedValue(value, depth = 0) {
  if (depth > MAX_JSON_DEPTH) return '[truncated]';
  if (typeof value === 'string') return sanitizeUntrustedText(value, 2048);
  if (typeof value === 'number' || typeof value === 'boolean' || value === null) return value;
  if (Array.isArray(value)) {
    return value.slice(0, 100).map((item) => sanitizeUntrustedValue(item, depth + 1));
  }
  if (isPlainObject(value)) {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      const cleanKey = sanitizeUntrustedText(k, 80);
      if (!cleanKey || cleanKey === '__proto__' || cleanKey === 'constructor' || cleanKey === 'prototype') continue;
      out[cleanKey] = sanitizeUntrustedValue(v, depth + 1);
    }
    return out;
  }
  return sanitizeUntrustedText(String(value), 256);
}

function fenceExternalPayload(payload, options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const rawSource = String(opts.source || 'external').trim().toLowerCase();
  const safeSource = ALLOWED_SOURCES.has(rawSource)
    ? rawSource
    : sanitizeSlug(rawSource, 'external');
  const maxBytes = normalizeByteBudget(opts.maxBytes, MAX_OUTPUT_BYTES);

  const openTag = `<${FENCE_TAG} source="${safeSource}" untrusted_data="true">`;
  const closeTag = `</${FENCE_TAG}>`;
  const wrapperBytes = Buffer.byteLength(openTag, 'utf8') + Buffer.byteLength(closeTag, 'utf8');
  const innerBudget = Math.max(0, maxBytes - wrapperBytes);

  let inner;
  if (typeof payload === 'string') {
    inner = sanitizeUntrustedText(payload, Math.max(innerBudget, 256));
  } else {
    const cleaned = sanitizeUntrustedValue(payload);
    let serialized = '';
    try {
      serialized = JSON.stringify(cleaned);
    } catch {
      serialized = '';
    }
    inner = sanitizeUntrustedText(serialized, Math.max(innerBudget, 256));
  }

  if (Buffer.byteLength(inner, 'utf8') > innerBudget) {
    const suffix = '...[truncated]';
    const suffixBytes = Buffer.byteLength(suffix, 'utf8');
    if (innerBudget > suffixBytes) {
      inner = clampUtf8(inner, innerBudget - suffixBytes) + suffix;
    } else {
      inner = clampUtf8(inner, innerBudget);
    }
  }

  return `${openTag}${inner}${closeTag}`;
}

// ---------------------------------------------------------------------------
// 4. Package Coordinate & Ecosystem Normalization
// ---------------------------------------------------------------------------

function inferEcosystemFromSources(pkg) {
  const sources = [];
  if (typeof pkg.source === 'string') sources.push(pkg.source);
  if (Array.isArray(pkg.sources)) {
    for (const s of pkg.sources) {
      if (typeof s === 'string') sources.push(s);
    }
  }
  for (const raw of sources) {
    const s = raw.toLowerCase();
    if (
      s.includes('package-lock.json') ||
      s.includes('package.json') ||
      s.includes('yarn.lock') ||
      s.includes('pnpm-lock') ||
      s.includes('npm')
    ) {
      return 'npm';
    }
    if (s.includes('cargo.lock') || s.includes('cargo.toml') || s.includes('cargo-deny') || s.includes('crate')) {
      return 'crates';
    }
    if (
      s.includes('requirements') ||
      s.includes('pyproject.toml') ||
      s.includes('poetry.lock') ||
      s.includes('pipfile') ||
      s.includes('pypi')
    ) {
      return 'pypi';
    }
    if (s.includes('go.mod') || s.includes('go.sum') || s.includes('golang')) {
      return 'go';
    }
    if (s.includes('pom.xml') || s.includes('gradle') || s.includes('maven')) {
      return 'maven';
    }
    if (s.includes('packages.lock.json') || s.includes('.csproj') || s.includes('nuget')) {
      return 'nuget';
    }
  }
  return null;
}

function parsePurlBasics(purl) {
  if (typeof purl !== 'string' || !purl.startsWith('pkg:')) return null;
  const body = purl.slice(4).split('?')[0].split('#')[0];
  const slashIdx = body.indexOf('/');
  if (slashIdx <= 0) return null;
  const ecosystem = body.slice(0, slashIdx).toLowerCase();
  const rest = body.slice(slashIdx + 1);
  const atIdx = rest.lastIndexOf('@');
  const namePart = atIdx > 0 ? rest.slice(0, atIdx) : rest;
  const version = atIdx > 0 ? decodeSafeComponent(rest.slice(atIdx + 1)) : '';
  const decodedName = namePart
    .split('/')
    .map(decodeSafeComponent)
    .join('/');
  return { ecosystem, name: decodedName, version };
}

function decodeSafeComponent(raw) {
  try {
    return decodeURIComponent(String(raw || ''));
  } catch {
    return String(raw || '');
  }
}

function isSafeCoordinateSegment(seg) {
  if (typeof seg !== 'string' || !seg.trim() || seg.length > 160) return false;
  if (!SAFE_SEGMENT_RE.test(seg)) return false;
  if (seg === '.' || seg === '..' || seg.includes('/..') || seg.includes('../')) return false;
  return true;
}

function normalizeClearlyDefinedCoordinate(pkg = {}) {
  if (!isPlainObject(pkg)) return null;
  const purlInfo = typeof pkg.purl === 'string' ? parsePurlBasics(pkg.purl) : null;

  const rawEco = String(
    pkg.ecosystem ||
      pkg.type ||
      (purlInfo && purlInfo.ecosystem) ||
      inferEcosystemFromSources(pkg) ||
      ''
  )
    .trim()
    .toLowerCase();
  const mapped = CLEARLYDEFINED_ECOSYSTEM_MAP[rawEco];
  if (!mapped) return null;

  let rawName = String(pkg.name || (purlInfo && purlInfo.name) || '').trim();
  const rawRevision = String(pkg.revision || pkg.version || (purlInfo && purlInfo.version) || '').trim();
  if (!rawName || !rawRevision || !SAFE_VERSION_RE.test(rawRevision)) return null;

  let namespace = typeof pkg.namespace === 'string' && pkg.namespace.trim() ? pkg.namespace.trim() : '-';
  let name = rawName;

  if (mapped.type === 'npm') {
    if (rawName.startsWith('@') && rawName.includes('/')) {
      const idx = rawName.indexOf('/');
      namespace = rawName.slice(0, idx);
      name = rawName.slice(idx + 1);
    } else if (namespace !== '-' && !namespace.startsWith('@')) {
      namespace = `@${namespace}`;
    }
  } else if (mapped.type === 'go') {
    const lastSlash = rawName.lastIndexOf('/');
    if (lastSlash > 0 && namespace === '-') {
      namespace = rawName.slice(0, lastSlash);
      name = rawName.slice(lastSlash + 1);
    }
  } else if (mapped.type === 'maven') {
    if (namespace === '-') {
      const sepIdx = rawName.includes(':') ? rawName.indexOf(':') : rawName.indexOf('/');
      if (sepIdx <= 0) return null;
      namespace = rawName.slice(0, sepIdx);
      name = rawName.slice(sepIdx + 1);
    }
  }

  if (!isSafeCoordinateSegment(namespace) || !isSafeCoordinateSegment(name)) {
    return null;
  }
  if (name.includes('/')) return null;
  if (mapped.type !== 'go' && namespace.includes('/')) return null;

  const encodedPath = [
    encodeURIComponent(mapped.type),
    encodeURIComponent(mapped.provider),
    encodeURIComponent(namespace),
    encodeURIComponent(name),
    encodeURIComponent(rawRevision),
  ].join('/');

  return {
    ecosystem: rawEco,
    type: mapped.type,
    provider: mapped.provider,
    namespace,
    name,
    revision: rawRevision,
    coordinate: `${mapped.type}/${mapped.provider}/${namespace}/${name}/${rawRevision}`,
    path: `/definitions/${encodedPath}`,
  };
}

function normalizeOsvQueryPackage(pkg = {}) {
  if (!isPlainObject(pkg)) return null;
  const purlInfo = typeof pkg.purl === 'string' ? parsePurlBasics(pkg.purl) : null;

  const rawEco = String(
    pkg.ecosystem ||
      pkg.type ||
      (purlInfo && purlInfo.ecosystem) ||
      inferEcosystemFromSources(pkg) ||
      ''
  )
    .trim()
    .toLowerCase();
  const ecosystem = OSV_ECOSYSTEM_MAP[rawEco];
  if (!ecosystem) return null;

  const name = String(pkg.name || (purlInfo && purlInfo.name) || '').trim();
  const version = String(pkg.version || pkg.revision || (purlInfo && purlInfo.version) || '').trim();
  if (!name || !isSafeCoordinateSegment(name) || !version || !SAFE_VERSION_RE.test(version)) {
    return null;
  }

  return {
    name,
    ecosystem,
    version,
  };
}

// ---------------------------------------------------------------------------
// 5. ClearlyDefined Read-Only Adapter (`lookupClearlyDefined`)
// ---------------------------------------------------------------------------

function extractClearlyDefinedRecord(coord, parsed) {
  const licensed = isPlainObject(parsed && parsed.licensed) ? parsed.licensed : {};
  const facets = isPlainObject(licensed.facets) ? licensed.facets : {};
  const core = isPlainObject(facets.core) ? facets.core : {};
  const coreDiscovered = isPlainObject(core.discovered) ? core.discovered : {};
  const fallbackDiscovered = isPlainObject(licensed.discovered) ? licensed.discovered : {};
  const coreAttribution = isPlainObject(core.attribution) ? core.attribution : {};
  const fallbackAttribution = isPlainObject(licensed.attribution) ? licensed.attribution : {};

  const declaredRaw = typeof licensed.declared === 'string' ? licensed.declared.trim() : '';
  const declared =
    declaredRaw && !/^(?:none|noassertion|other)$/i.test(declaredRaw)
      ? sanitizeUntrustedText(declaredRaw, 120)
      : null;

  const rawDiscovered = Array.isArray(coreDiscovered.expressions)
    ? coreDiscovered.expressions
    : (Array.isArray(fallbackDiscovered.expressions) ? fallbackDiscovered.expressions : []);
  const discovered = [];
  for (const expr of rawDiscovered) {
    if (typeof expr !== 'string') continue;
    const clean = sanitizeUntrustedText(expr, 120);
    if (clean && !/^(?:none|noassertion|other)$/i.test(clean) && !discovered.includes(clean) && discovered.length < 6) {
      discovered.push(clean);
    }
  }

  const rawParties = Array.isArray(coreAttribution.parties)
    ? coreAttribution.parties
    : (Array.isArray(fallbackAttribution.parties) ? fallbackAttribution.parties : []);
  const attributionParties = [];
  for (const party of rawParties) {
    if (typeof party !== 'string' || !party.trim()) continue;
    if (attributionParties.length >= 4) break;
    attributionParties.push(
      fenceExternalPayload(party, {
        source: 'clearlydefined',
        maxBytes: MAX_FENCED_FIELD_BYTES,
      })
    );
  }

  const scoresObj = isPlainObject(parsed && parsed.scores) ? parsed.scores : {};
  const licensedScore = isPlainObject(licensed.score) ? licensed.score : {};
  const describedScore = isPlainObject(parsed && parsed.described && parsed.described.score)
    ? parsed.described.score
    : {};
  const candidateScore = [scoresObj.effective, licensedScore.total, describedScore.total].find(
    (v) => typeof v === 'number' && Number.isFinite(v)
  );
  const curationScore =
    candidateScore !== undefined ? Math.max(0, Math.min(100, Math.round(candidateScore))) : null;

  const spdx = declared || (discovered.length === 1 ? discovered[0] : (discovered.length > 1 ? `(${discovered.join(' AND ')})` : null));
  const summaryParts = [];
  if (declared) summaryParts.push(`declared=${declared}`);
  if (discovered.length > 0) summaryParts.push(`discovered=${discovered.slice(0, 3).join(',')}`);
  if (curationScore !== null) summaryParts.push(`score=${curationScore}`);

  return {
    coordinate: coord.coordinate,
    name: coord.namespace !== '-' && coord.type === 'npm' ? `${coord.namespace}/${coord.name}` : coord.name,
    version: coord.revision,
    ecosystem: coord.ecosystem,
    declared,
    discovered,
    spdx,
    curationScore,
    attributionParties,
    fencedSummary: fenceExternalPayload(summaryParts.join('; ') || 'no-license-metadata', {
      source: 'clearlydefined',
      maxBytes: MAX_FENCED_FIELD_BYTES,
    }),
  };
}

function fitAdapterResultToBudget(envelope, listKey, maxBytes) {
  const budget = normalizeByteBudget(maxBytes, MAX_OUTPUT_BYTES);
  const trySerialize = (obj) => {
    const json = JSON.stringify(obj);
    const bytes = Buffer.byteLength(json, 'utf8');
    return bytes <= budget ? { obj, bytes } : null;
  };

  let fitted = trySerialize(envelope);
  if (fitted) return fitted.obj;

  const list = Array.isArray(envelope[listKey]) ? envelope[listKey] : [];
  let lo = 0;
  let hi = list.length;
  let best = null;
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const candidate = {
      ...envelope,
      [listKey]: list.slice(0, mid),
      truncated: true,
    };
    const res = trySerialize(candidate);
    if (res) {
      best = res.obj;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (best) return best;

  return {
    ok: envelope.ok !== false,
    framing: REQUIRED_FRAMING,
    adapter: envelope.adapter,
    skipped: Boolean(envelope.skipped),
    ...(envelope.reason ? { reason: envelope.reason } : {}),
    [listKey]: [],
    truncated: true,
  };
}

async function lookupClearlyDefined(packages = [], options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const enclaveState = resolveEnclaveState(opts);
  if (enclaveState.enclave) {
    return buildEnclaveSkippedResult('clearlydefined', enclaveState);
  }

  const baseUrl = typeof opts.baseUrl === 'string' && opts.baseUrl.trim()
    ? opts.baseUrl.trim().replace(/\/+$/, '')
    : `https://${ALLOWED_HOSTS.clearlydefined}`;
  // Validate baseUrl up front (fail closed on non-HTTPS or non-allowlisted hosts).
  assertAllowlistedUrl(`${baseUrl}/definitions/npm/npmjs/-/probe/0.0.0`, ALLOWED_HOSTS.clearlydefined);

  const inputList = Array.isArray(packages) ? packages : [];
  const maxLookups = Math.max(1, Math.min(Number(opts.maxLookups) || MAX_CLEARLYDEFINED_LOOKUPS, 50));
  const maxBytes = normalizeByteBudget(opts.maxBytes, MAX_OUTPUT_BYTES);

  const normalized = [];
  const seenCoords = new Set();
  for (const pkg of inputList) {
    const coord = normalizeClearlyDefinedCoordinate(pkg);
    if (!coord || seenCoords.has(coord.coordinate)) continue;
    seenCoords.add(coord.coordinate);
    normalized.push(coord);
    if (normalized.length >= maxLookups) break;
  }

  const results = [];
  const errors = [];

  for (const coord of normalized) {
    const url = `${baseUrl}${coord.path}`;
    try {
      const res = await performAllowlistedFetch(
        url,
        {
          method: 'GET',
          headers: {
            Accept: 'application/json',
          },
        },
        {
          expectedHost: ALLOWED_HOSTS.clearlydefined,
          fetchFn: opts.fetchFn,
          timeoutMs: opts.timeoutMs,
          maxResponseBytes: opts.maxResponseBytes,
        }
      );

      if (!res.ok) {
        errors.push({
          coordinate: coord.coordinate,
          code: `HTTP_${res.status || 'ERROR'}`,
          message: `ClearlyDefined returned HTTP ${res.status || 'error'}`,
        });
        continue;
      }

      const parsed = safeJsonParse(res.bodyText);
      if (!isPlainObject(parsed)) {
        errors.push({
          coordinate: coord.coordinate,
          code: 'ADAPTER_PARSE_ERROR',
          message: 'ClearlyDefined returned malformed JSON',
        });
        continue;
      }

      results.push(extractClearlyDefinedRecord(coord, parsed));
    } catch (err) {
      // Fail-closed for URL/host/redirect policy violations; fail-soft for network/timeout errors.
      if (
        err &&
        (err.code === 'ADAPTER_URL_REJECTED' ||
          err.code === 'ADAPTER_HOST_NOT_ALLOWLISTED' ||
          err.code === 'ADAPTER_HOST_MISMATCH' ||
          err.code === 'ADAPTER_REDIRECT_BLOCKED')
      ) {
        throw err;
      }
      errors.push({
        coordinate: coord.coordinate,
        code: (err && err.code) || 'ADAPTER_REQUEST_FAILED',
        message: scrubString((err && err.message) || 'ClearlyDefined lookup failed', 120),
      });
    }
  }

  const envelope = {
    ok: true,
    framing: REQUIRED_FRAMING,
    adapter: 'clearlydefined',
    skipped: false,
    queried: normalized.length,
    resolved: results.length,
    results,
    ...(errors.length > 0 ? { errors: errors.slice(0, 10) } : {}),
    truncated: inputList.length > normalized.length,
  };

  return fitAdapterResultToBudget(envelope, 'results', maxBytes);
}

// ---------------------------------------------------------------------------
// 6. OSV.dev Read-Only Adapter (`lookupOsvAdvisories`)
// ---------------------------------------------------------------------------

function normalizeOsvSeverity(vuln) {
  const dbSpec = isPlainObject(vuln && vuln.database_specific) ? vuln.database_specific : {};
  const rawDbSev = typeof dbSpec.severity === 'string' ? dbSpec.severity.trim().toUpperCase() : '';
  if (rawDbSev && Object.prototype.hasOwnProperty.call(SEVERITY_RANK, rawDbSev)) {
    return rawDbSev === 'MEDIUM' ? 'MODERATE' : rawDbSev;
  }

  const sevArr = Array.isArray(vuln && vuln.severity) ? vuln.severity : [];
  for (const item of sevArr) {
    if (!isPlainObject(item)) continue;
    const score = String(item.score || '').trim();
    const numeric = Number(score);
    if (Number.isFinite(numeric)) {
      if (numeric >= 9.0) return 'CRITICAL';
      if (numeric >= 7.0) return 'HIGH';
      if (numeric >= 4.0) return 'MODERATE';
      if (numeric > 0) return 'LOW';
    }
  }

  return 'UNKNOWN';
}

function extractOsvAdvisoriesForPackage(pkg, vulns) {
  const list = Array.isArray(vulns) ? vulns : [];
  const out = [];
  const seenIds = new Set();

  for (const v of list) {
    if (!isPlainObject(v) || typeof v.id !== 'string') continue;
    const cleanId = sanitizeUntrustedText(v.id, 64);
    if (!cleanId || !SAFE_ADVISORY_ID_RE.test(cleanId) || seenIds.has(cleanId)) continue;
    seenIds.add(cleanId);

    const aliases = [];
    if (Array.isArray(v.aliases)) {
      for (const a of v.aliases) {
        if (typeof a !== 'string') continue;
        const cleanAlias = sanitizeUntrustedText(a, 64);
        if (cleanAlias && SAFE_ADVISORY_ID_RE.test(cleanAlias) && !aliases.includes(cleanAlias) && aliases.length < 6) {
          aliases.push(cleanAlias);
        }
      }
    }

    const severity = normalizeOsvSeverity(v);
    const cvssEntry = Array.isArray(v.severity)
      ? v.severity.find((s) => isPlainObject(s) && typeof s.score === 'string' && s.score.trim())
      : null;
    const rawSummary =
      (typeof v.summary === 'string' && v.summary.trim()) ||
      (typeof v.details === 'string' && v.details.trim()) ||
      `${cleanId} advisory`;

    out.push({
      package: pkg.name,
      version: pkg.version,
      ecosystem: pkg.ecosystem,
      id: cleanId,
      aliases,
      severity,
      ...(cvssEntry
        ? {
            severityVector: sanitizeUntrustedText(`${cvssEntry.type || 'CVSS'}:${cvssEntry.score}`, 64),
          }
        : {}),
      summary: fenceExternalPayload(rawSummary, {
        source: 'osv',
        maxBytes: MAX_FENCED_FIELD_BYTES,
      }),
    });
  }

  return out;
}

async function lookupOsvAdvisories(packages = [], options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const enclaveState = resolveEnclaveState(opts);
  if (enclaveState.enclave) {
    return buildEnclaveSkippedResult('osv', enclaveState);
  }

  const baseUrl = typeof opts.baseUrl === 'string' && opts.baseUrl.trim()
    ? opts.baseUrl.trim().replace(/\/+$/, '')
    : `https://${ALLOWED_HOSTS.osv}`;
  const useSingleEndpoint = opts.endpoint === 'query';
  const endpointUrl = assertAllowlistedUrl(
    `${baseUrl}/v1/${useSingleEndpoint ? 'query' : 'querybatch'}`,
    ALLOWED_HOSTS.osv
  );

  const inputList = Array.isArray(packages) ? packages : [];
  const maxBytes = normalizeByteBudget(opts.maxBytes, MAX_OUTPUT_BYTES);
  const batchSize = Math.max(1, Math.min(Number(opts.batchSize) || MAX_OSV_BATCH_SIZE, MAX_OSV_BATCH_SIZE));

  const normalized = [];
  const seenKeys = new Set();
  for (const pkg of inputList) {
    const q = normalizeOsvQueryPackage(pkg);
    if (!q) continue;
    const key = `${q.ecosystem}::${q.name.toLowerCase()}::${q.version}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    normalized.push(q);
    if (normalized.length >= batchSize * 2) break;
  }

  if (normalized.length === 0) {
    return {
      ok: true,
      framing: REQUIRED_FRAMING,
      adapter: 'osv',
      skipped: false,
      queried: 0,
      totalAdvisories: 0,
      results: [],
      truncated: false,
    };
  }

  const advisories = [];
  const errors = [];

  if (useSingleEndpoint) {
    for (const pkg of normalized.slice(0, batchSize)) {
      const bodyStr = JSON.stringify({
        package: { name: pkg.name, ecosystem: pkg.ecosystem },
        version: pkg.version,
      });
      if (Buffer.byteLength(bodyStr, 'utf8') > MAX_OSV_REQUEST_BYTES) continue;

      try {
        const res = await performAllowlistedFetch(
          endpointUrl,
          {
            method: 'POST',
            headers: {
              Accept: 'application/json',
              'Content-Type': 'application/json',
            },
            body: bodyStr,
          },
          {
            expectedHost: ALLOWED_HOSTS.osv,
            fetchFn: opts.fetchFn,
            timeoutMs: opts.timeoutMs,
            maxResponseBytes: opts.maxResponseBytes,
          }
        );

        if (!res.ok) {
          errors.push({
            package: pkg.name,
            code: `HTTP_${res.status || 'ERROR'}`,
            message: `OSV.dev returned HTTP ${res.status || 'error'}`,
          });
          continue;
        }
        const parsed = safeJsonParse(res.bodyText);
        if (!isPlainObject(parsed)) {
          errors.push({
            package: pkg.name,
            code: 'ADAPTER_PARSE_ERROR',
            message: 'OSV.dev returned malformed JSON',
          });
          continue;
        }
        advisories.push(...extractOsvAdvisoriesForPackage(pkg, parsed.vulns));
      } catch (err) {
        if (
          err &&
          (err.code === 'ADAPTER_URL_REJECTED' ||
            err.code === 'ADAPTER_HOST_NOT_ALLOWLISTED' ||
            err.code === 'ADAPTER_HOST_MISMATCH' ||
            err.code === 'ADAPTER_REDIRECT_BLOCKED')
        ) {
          throw err;
        }
        errors.push({
          package: pkg.name,
          code: (err && err.code) || 'ADAPTER_REQUEST_FAILED',
          message: scrubString((err && err.message) || 'OSV.dev query failed', 120),
        });
      }
    }
  } else {
    for (let offset = 0; offset < normalized.length; offset += batchSize) {
      const slice = normalized.slice(offset, offset + batchSize);
      const bodyStr = JSON.stringify({
        queries: slice.map((pkg) => ({
          package: { name: pkg.name, ecosystem: pkg.ecosystem },
          version: pkg.version,
        })),
      });
      if (Buffer.byteLength(bodyStr, 'utf8') > MAX_OSV_REQUEST_BYTES) {
        errors.push({
          code: 'ADAPTER_REQUEST_TOO_LARGE',
          message: 'OSV.dev batch request exceeded byte budget',
        });
        continue;
      }

      try {
        const res = await performAllowlistedFetch(
          endpointUrl,
          {
            method: 'POST',
            headers: {
              Accept: 'application/json',
              'Content-Type': 'application/json',
            },
            body: bodyStr,
          },
          {
            expectedHost: ALLOWED_HOSTS.osv,
            fetchFn: opts.fetchFn,
            timeoutMs: opts.timeoutMs,
            maxResponseBytes: opts.maxResponseBytes,
          }
        );

        if (!res.ok) {
          errors.push({
            code: `HTTP_${res.status || 'ERROR'}`,
            message: `OSV.dev querybatch returned HTTP ${res.status || 'error'}`,
          });
          continue;
        }
        const parsed = safeJsonParse(res.bodyText);
        if (!isPlainObject(parsed) || !Array.isArray(parsed.results)) {
          errors.push({
            code: 'ADAPTER_PARSE_ERROR',
            message: 'OSV.dev querybatch returned malformed JSON',
          });
          continue;
        }

        const count = Math.min(slice.length, parsed.results.length);
        for (let i = 0; i < count; i += 1) {
          const entry = parsed.results[i];
          if (!isPlainObject(entry)) continue;
          advisories.push(...extractOsvAdvisoriesForPackage(slice[i], entry.vulns));
        }
      } catch (err) {
        if (
          err &&
          (err.code === 'ADAPTER_URL_REJECTED' ||
            err.code === 'ADAPTER_HOST_NOT_ALLOWLISTED' ||
            err.code === 'ADAPTER_HOST_MISMATCH' ||
            err.code === 'ADAPTER_REDIRECT_BLOCKED')
        ) {
          throw err;
        }
        errors.push({
          code: (err && err.code) || 'ADAPTER_REQUEST_FAILED',
          message: scrubString((err && err.message) || 'OSV.dev batch query failed', 120),
        });
      }
    }
  }

  // Sort advisories deterministically by severity (CRITICAL -> HIGH -> MODERATE -> LOW -> UNKNOWN), then ID.
  advisories.sort(
    (a, b) =>
      ((SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0)) ||
      a.id.localeCompare(b.id) ||
      a.package.localeCompare(b.package)
  );

  const envelope = {
    ok: true,
    framing: REQUIRED_FRAMING,
    adapter: 'osv',
    skipped: false,
    queried: normalized.length,
    totalAdvisories: advisories.length,
    results: advisories,
    ...(errors.length > 0 ? { errors: errors.slice(0, 10) } : {}),
    truncated: inputList.length > normalized.length,
  };

  return fitAdapterResultToBudget(envelope, 'results', maxBytes);
}

module.exports = {
  MAX_OUTPUT_BYTES,
  HARD_MAX_FENCED_BYTES,
  DEFAULT_TIMEOUT_MS,
  MAX_TIMEOUT_MS,
  MAX_RAW_RESPONSE_BYTES,
  MAX_OSV_BATCH_SIZE,
  ALLOWED_HOSTS,
  ALLOWED_HOST_SET,
  FENCE_TAG,
  resolveEnclaveState,
  assertAllowlistedUrl,
  sanitizeUntrustedText,
  fenceExternalPayload,
  normalizeClearlyDefinedCoordinate,
  normalizeOsvQueryPackage,
  lookupClearlyDefined,
  lookupOsvAdvisories,
};
