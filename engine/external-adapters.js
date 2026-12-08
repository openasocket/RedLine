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
  readRegularFileSafe,
} = require('../lib/fs-safe');
const {
  REDLINE_FILE,
  REQUIRED_FRAMING,
  REGULATED_TIERS,
  findSensitiveMatch,
  unescapeJsonText,
  extractBase64DecodedStrings,
  sanitizeText,
  sanitizeSlug,
  localLedgerFile,
  sharedLedgerFile,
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
const MAX_OSV_HYDRATE_VULNS = 10;
const MAX_CLEARLYDEFINED_LOOKUPS = 25;
const MAX_JSON_DEPTH = 20;
const MAX_FENCED_FIELD_BYTES = 228; // Stays <= 240 even if passed through `scrubValue`
const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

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
const BIDI_AND_INVISIBLE_RE =
  /[\u00AD\u034F\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2069\u061C\uFEFF\u{E0000}-\u{E007F}]/gu;
const DISALLOWED_CTRL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g;

// Nested fence-tag & Crew/RedLine wire-tag smuggling neutralization patterns.
const FENCE_TAG_ANGLE_RE = /<\s*\/?\s*untrusted_external_human_data\b[^>]*>?/gi;
const FENCE_TAG_BARE_RE = /untrusted_external_human_data/gi;
const WIRE_TAG_FULL_RE = /\[\s*(?:CREW|REDLINE)\s*[-_]\s*[A-Za-z0-9_-]+[^\]]*\]?/gi;
const WIRE_TAG_PREFIX_RE = /\[\s*(?:CREW|REDLINE)\b/gi;

// Unified vendor/JWT/Basic secret scrubbing on top of `hooks/ledger.js` + `engine/datasets.js`.
const EXTRA_SECRET_RE = new RegExp(
  '\\b(?:sk|rk|pk)_test_[A-Za-z0-9]{16,}\\b|' +
    '\\b(?:whsec|glpat|sbp|hf)_[A-Za-z0-9_-]{16,}\\b|' +
    '\\bsq0(?:atp|csp)-[A-Za-z0-9_-]{16,}\\b|' +
    '\\bSG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}\\b|' +
    '\\beyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\b|' +
    '\\bBasic\\s+[A-Za-z0-9._~+/=-]{12,}',
  'gi'
);

const SAFE_SEGMENT_RE = /^[A-Za-z0-9@._/+:-]{1,160}$/;
const SAFE_VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,95}$/;
const SAFE_ADVISORY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$/;
const SAFE_ISO_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2}))?$/;
const SAFE_SPDX_ATOM_RE = /^(?:DocumentRef-[A-Za-z0-9.-]+:)?(?:LicenseRef-[A-Za-z0-9.-]+|[A-Za-z0-9][A-Za-z0-9.-]{0,62}\+?)$/;
const SAFE_CVSS_VECTOR_RE =
  /^(?:CVSS_V[234]|CVSS):(?:(?:[0-9](?:\.[0-9])?|10(?:\.0)?)|CVSS:[234]\.[01]\/[A-Za-z0-9:/._-]+)$/;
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

  if (isTruthyFlag(opts.enclave)) {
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

  // Always inspect on-disk ledgers when `opts.root` is supplied; never let `opts.compartment`
  // bypass or downgrade a regulated or unreadable on-disk `.redline.json` / local ledger.
  if (!ledger && opts.root) {
    const absRoot = path.resolve(opts.root);
    ledger = readLedger(absRoot, env);
    if (!ledger) {
      // Fail closed if EITHER shared `.redline.json` OR private local ledger exists on disk
      // (including symlinks/corrupt/oversized files) or throws a non-ENOENT error.
      const candidatePaths = [sharedLedgerFile(absRoot), localLedgerFile(absRoot, env)];
      for (const ledgerPath of candidatePaths) {
        try {
          fs.lstatSync(ledgerPath);
          if (!reasons.includes('ledger:unreadable')) reasons.push('ledger:unreadable');
          compartmentTier = 'unknown';
          break;
        } catch (err) {
          if (!err || err.code !== 'ENOENT') {
            if (!reasons.includes('ledger:unreadable')) reasons.push('ledger:unreadable');
            compartmentTier = 'unknown';
            break;
          }
        }
      }
    }
  }

  if (ledger && isPlainObject(ledger.compartment)) {
    const tier = String(ledger.compartment.tier || '').trim().toLowerCase();
    if (tier && compartmentTier !== 'unknown') {
      compartmentTier = tier;
    }
  }

  // `opts.compartment` may only tighten to a regulated tier (never weaken an on-disk regulated or unreadable tier).
  if (isPlainObject(opts.compartment)) {
    const directTier = String(opts.compartment.tier || '').trim().toLowerCase();
    if (REGULATED_TIERS.has(directTier)) {
      compartmentTier = directTier;
    } else if (directTier && compartmentTier === 'commercial') {
      compartmentTier = directTier;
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

function assertAllowlistedBaseUrl(rawBaseUrl, expectedHost) {
  const normalizedUrl = assertAllowlistedUrl(rawBaseUrl, expectedHost);
  const parsed = new URL(normalizedUrl);
  if ((parsed.pathname !== '' && parsed.pathname !== '/') || parsed.search || parsed.hash) {
    throw makeSafeError(
      'ADAPTER_URL_REJECTED',
      'External adapter baseUrl must be an origin-only HTTPS URL without path, query, or fragment'
    );
  }
  return parsed.origin;
}

function raceWithSignal(promise, signal, onAbort) {
  if (!signal) return promise;
  if (signal.aborted) {
    if (typeof onAbort === 'function') onAbort();
    const err = new Error('External adapter request timed out');
    err.name = 'AbortError';
    return Promise.reject(err);
  }
  return new Promise((resolve, reject) => {
    const abortHandler = () => {
      if (typeof onAbort === 'function') {
        try {
          onAbort();
        } catch {
          // ignore abort cleanup error
        }
      }
      const err = new Error('External adapter request timed out');
      err.name = 'AbortError';
      reject(err);
    };
    signal.addEventListener('abort', abortHandler, { once: true });
    Promise.resolve(promise).then(
      (val) => {
        signal.removeEventListener('abort', abortHandler);
        resolve(val);
      },
      (err) => {
        signal.removeEventListener('abort', abortHandler);
        reject(err);
      }
    );
  });
}

function isRedirectFetchError(err) {
  if (!err || typeof err !== 'object') return false;
  const haystacks = [
    err.message,
    err.code,
    err.cause && err.cause.message,
    err.cause && err.cause.code,
  ];
  return haystacks.some((s) => typeof s === 'string' && /redirect/i.test(s));
}

async function readBoundedResponseText(response, maxBytes = MAX_RAW_RESPONSE_BYTES, signal = null) {
  const cap = Math.max(1024, Math.min(Number(maxBytes) || MAX_RAW_RESPONSE_BYTES, 2 * 1024 * 1024));

  if (response && response.headers && typeof response.headers.get === 'function') {
    const clRaw = response.headers.get('content-length');
    if (clRaw !== null && clRaw !== undefined && String(clRaw).trim() !== '') {
      const clTrimmed = String(clRaw).trim();
      if (!/^\d+$/.test(clTrimmed)) {
        throw makeSafeError('ADAPTER_BAD_RESPONSE', 'Malformed or multi-value Content-Length header rejected');
      }
      const cl = Number(clTrimmed);
      if (!Number.isFinite(cl) || cl > cap) {
        throw makeSafeError('ADAPTER_RESPONSE_TOO_LARGE', `External response Content-Length exceeds ${cap} byte cap`);
      }
    }
  }

  // Prefer streaming reader when available to enforce byte limit and abort timeout without buffering unbounded bodies.
  if (response && response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    const cancelReader = () => {
      try {
        const p = reader.cancel();
        if (p && typeof p.catch === 'function') p.catch(() => {});
      } catch {
        // ignore cancel error
      }
    };
    try {
      while (true) {
        const { done, value } = await raceWithSignal(reader.read(), signal, cancelReader);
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
    const text = await raceWithSignal(response.text(), signal);
    const str = typeof text === 'string' ? text : '';
    if (Buffer.byteLength(str, 'utf8') > cap) {
      throw makeSafeError('ADAPTER_RESPONSE_TOO_LARGE', `External response exceeded ${cap} byte cap`);
    }
    return str;
  }

  if (response && typeof response.json === 'function') {
    const obj = await raceWithSignal(response.json(), signal);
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
    const response = await raceWithSignal(
      fetchFn(safeUrl, {
        ...fetchInit,
        redirect: 'error',
        signal: controller.signal,
      }),
      controller.signal
    );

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

    const bodyText = await readBoundedResponseText(
      response,
      options.maxResponseBytes || MAX_RAW_RESPONSE_BYTES,
      controller.signal
    );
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
    if (isRedirectFetchError(err)) {
      throw makeSafeError('ADAPTER_REDIRECT_BLOCKED', 'Redirects are prohibited for external adapters');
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
  if (seg !== seg.trim()) return false;
  if (!SAFE_SEGMENT_RE.test(seg)) return false;
  if (
    seg === '.' ||
    seg === '..' ||
    seg.startsWith('/') ||
    seg.endsWith('/') ||
    seg.includes('//') ||
    seg.startsWith('./') ||
    seg.endsWith('/.') ||
    seg.includes('/./') ||
    seg.includes('/..') ||
    seg.includes('../')
  ) {
    return false;
  }
  return true;
}

function isValidSpdxExpression(rawExpr) {
  if (typeof rawExpr !== 'string') return false;
  const trimmed = rawExpr.trim();
  if (!trimmed || trimmed.length > 120) return false;
  if (/^(?:none|noassertion|other)$/i.test(trimmed)) return false;
  if (/[^\x20-\x7E]/.test(trimmed)) return false;

  const tokens = trimmed.match(/\(|\)|[^\s()]+/g);
  if (!tokens || tokens.length === 0 || tokens.length > 32) return false;

  let depth = 0;
  let expectOperand = true;
  let prevWasWith = false;
  for (const tok of tokens) {
    if (tok === '(') {
      if (!expectOperand || prevWasWith) return false;
      depth += 1;
      if (depth > 8) return false;
      continue;
    }
    if (tok === ')') {
      if (expectOperand || depth === 0) return false;
      depth -= 1;
      continue;
    }
    const upper = tok.toUpperCase();
    if (upper === 'AND' || upper === 'OR' || upper === 'WITH') {
      if (expectOperand || (upper === 'WITH' && prevWasWith)) return false;
      expectOperand = true;
      prevWasWith = upper === 'WITH';
      continue;
    }
    if (!expectOperand) return false;
    if (!SAFE_SPDX_ATOM_RE.test(tok)) return false;
    expectOperand = false;
    prevWasWith = false;
  }
  return depth === 0 && !expectOperand;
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
  const mapped = hasOwn(CLEARLYDEFINED_ECOSYSTEM_MAP, rawEco)
    ? CLEARLYDEFINED_ECOSYSTEM_MAP[rawEco]
    : null;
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
    } else if (namespace === '-' && purlInfo && purlInfo.name && purlInfo.name.startsWith('@') && purlInfo.name.includes('/')) {
      const idx = purlInfo.name.indexOf('/');
      namespace = purlInfo.name.slice(0, idx);
      name = purlInfo.name.slice(idx + 1);
    } else if (namespace !== '-' && !namespace.startsWith('@')) {
      namespace = `@${namespace}`;
    }
  } else if (mapped.type === 'go') {
    const lastSlash = rawName.lastIndexOf('/');
    if (lastSlash > 0 && namespace === '-') {
      namespace = rawName.slice(0, lastSlash);
      name = rawName.slice(lastSlash + 1);
    } else if (namespace === '-' && purlInfo && purlInfo.name && purlInfo.name.includes('/')) {
      const pIdx = purlInfo.name.lastIndexOf('/');
      namespace = purlInfo.name.slice(0, pIdx);
      name = purlInfo.name.slice(pIdx + 1);
    }
  } else if (mapped.type === 'maven') {
    if (namespace === '-') {
      let mavenCandidate = rawName;
      if (!mavenCandidate.includes(':') && !mavenCandidate.includes('/') && purlInfo && purlInfo.name) {
        mavenCandidate = purlInfo.name;
      }
      const sepIdx = mavenCandidate.includes(':') ? mavenCandidate.indexOf(':') : mavenCandidate.indexOf('/');
      if (sepIdx <= 0) return null;
      namespace = mavenCandidate.slice(0, sepIdx);
      name = mavenCandidate.slice(sepIdx + 1);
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
  const ecosystem = hasOwn(OSV_ECOSYSTEM_MAP, rawEco) ? OSV_ECOSYSTEM_MAP[rawEco] : null;
  if (!ecosystem) return null;

  const rawNamespace = typeof pkg.namespace === 'string' && pkg.namespace.trim() && pkg.namespace.trim() !== '-'
    ? pkg.namespace.trim()
    : '';
  let name = String(pkg.name || (purlInfo && purlInfo.name) || '').trim();
  const version = String(pkg.version || pkg.revision || (purlInfo && purlInfo.version) || '').trim();
  if (!name || !version || !SAFE_VERSION_RE.test(version)) {
    return null;
  }

  if (ecosystem === 'Maven') {
    if (rawNamespace && !name.includes(':')) {
      name = `${rawNamespace}:${name}`;
    } else if (!name.includes(':') && !name.includes('/') && purlInfo && purlInfo.name) {
      name = purlInfo.name;
    }
    if (!name.includes(':') && name.includes('/')) {
      const idx = name.indexOf('/');
      name = `${name.slice(0, idx)}:${name.slice(idx + 1)}`;
    }
  } else if (ecosystem === 'npm') {
    if (rawNamespace && !name.startsWith('@') && !name.includes('/')) {
      const scope = rawNamespace.startsWith('@') ? rawNamespace : `@${rawNamespace}`;
      name = `${scope}/${name}`;
    } else if (!name.startsWith('@') && purlInfo && purlInfo.name && purlInfo.name.startsWith('@')) {
      name = purlInfo.name;
    }
  } else if (ecosystem === 'Go') {
    if (rawNamespace && !name.includes('/')) {
      name = `${rawNamespace}/${name}`;
    } else if (!name.includes('/') && purlInfo && purlInfo.name && purlInfo.name.includes('/')) {
      name = purlInfo.name;
    }
  }

  if (!isSafeCoordinateSegment(name)) {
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
  const declaredClean = declaredRaw ? sanitizeUntrustedText(declaredRaw, 120) : '';
  const declared = declaredClean && isValidSpdxExpression(declaredClean) ? declaredClean : null;

  const rawDiscovered = Array.isArray(coreDiscovered.expressions)
    ? coreDiscovered.expressions
    : (Array.isArray(fallbackDiscovered.expressions) ? fallbackDiscovered.expressions : []);
  const discovered = [];
  for (const expr of rawDiscovered) {
    if (typeof expr !== 'string') continue;
    const clean = sanitizeUntrustedText(expr, 120);
    if (clean && isValidSpdxExpression(clean) && !discovered.includes(clean) && discovered.length < 6) {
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

  let canonicalName = coord.name;
  if (coord.namespace !== '-') {
    if (coord.type === 'npm' || coord.type === 'go') {
      canonicalName = `${coord.namespace}/${coord.name}`;
    } else if (coord.type === 'maven') {
      canonicalName = `${coord.namespace}:${coord.name}`;
    }
  }

  return {
    coordinate: sanitizeUntrustedText(coord.coordinate, 180),
    name: sanitizeUntrustedText(canonicalName, 160),
    version: sanitizeUntrustedText(coord.revision, 96),
    ecosystem: sanitizeUntrustedText(coord.ecosystem, 32),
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

  const rawBaseUrl = typeof opts.baseUrl === 'string' && opts.baseUrl.trim()
    ? opts.baseUrl.trim()
    : `https://${ALLOWED_HOSTS.clearlydefined}`;
  // Validate baseUrl up front (fail closed on non-HTTPS, non-allowlisted hosts, or path/query/fragment injection).
  const baseUrl = assertAllowlistedBaseUrl(rawBaseUrl, ALLOWED_HOSTS.clearlydefined);

  const inputList = Array.isArray(packages) ? packages : [];
  const maxLookups = Math.max(1, Math.min(Number(opts.maxLookups) || MAX_CLEARLYDEFINED_LOOKUPS, 50));
  const maxBytes = normalizeByteBudget(opts.maxBytes, MAX_OUTPUT_BYTES);

  const normalized = [];
  const seenCoords = new Set();
  let capTruncated = false;
  for (const pkg of inputList) {
    const coord = normalizeClearlyDefinedCoordinate(pkg);
    if (!coord || seenCoords.has(coord.coordinate)) continue;
    seenCoords.add(coord.coordinate);
    if (normalized.length >= maxLookups) {
      capTruncated = true;
      break;
    }
    normalized.push(coord);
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
    truncated: capTruncated,
  };

  return fitAdapterResultToBudget(envelope, 'results', maxBytes);
}

// ---------------------------------------------------------------------------
// 6. OSV.dev Read-Only Adapter (`lookupOsvAdvisories`)
// ---------------------------------------------------------------------------

function scoreToSeverityLabel(numeric) {
  if (!Number.isFinite(numeric) || numeric <= 0) return null;
  if (numeric >= 9.0) return 'CRITICAL';
  if (numeric >= 7.0) return 'HIGH';
  if (numeric >= 4.0) return 'MODERATE';
  return 'LOW';
}

function computeCvssV3BaseScore(vector) {
  if (typeof vector !== 'string' || !/^CVSS:3\.[01]\//i.test(vector)) return null;
  const parts = vector.split('/').slice(1);
  const m = Object.create(null);
  for (const part of parts) {
    const idx = part.indexOf(':');
    if (idx <= 0) continue;
    m[part.slice(0, idx).toUpperCase()] = part.slice(idx + 1).toUpperCase();
  }
  const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const AC = { L: 0.77, H: 0.44 };
  const PR_U = { N: 0.85, L: 0.62, H: 0.27 };
  const PR_C = { N: 0.85, L: 0.68, H: 0.5 };
  const UI = { N: 0.85, R: 0.62 };
  const CIA = { N: 0, L: 0.22, H: 0.56 };

  const scopeChanged = m.S === 'C';
  if (
    !hasOwn(AV, m.AV) ||
    !hasOwn(AC, m.AC) ||
    !hasOwn(UI, m.UI) ||
    !hasOwn(CIA, m.C) ||
    !hasOwn(CIA, m.I) ||
    !hasOwn(CIA, m.A) ||
    (m.S !== 'U' && m.S !== 'C')
  ) {
    return null;
  }
  const prMap = scopeChanged ? PR_C : PR_U;
  if (!hasOwn(prMap, m.PR)) return null;

  const iss = 1 - (1 - CIA[m.C]) * (1 - CIA[m.I]) * (1 - CIA[m.A]);
  if (iss <= 0) return 0;
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  if (impact <= 0) return 0;

  const exploitability = 8.22 * AV[m.AV] * AC[m.AC] * prMap[m.PR] * UI[m.UI];
  const raw = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);
  // CVSS v3.1 Roundup: ceil to 1 decimal place
  return Math.ceil(Math.round(raw * 100000) / 10000) / 10;
}

function classifyCvssV4Vector(vector) {
  if (typeof vector !== 'string' || !/^CVSS:4\.0\//i.test(vector)) return null;
  const parts = vector.split('/').slice(1);
  const m = Object.create(null);
  for (const part of parts) {
    const idx = part.indexOf(':');
    if (idx <= 0) continue;
    m[part.slice(0, idx).toUpperCase()] = part.slice(idx + 1).toUpperCase();
  }
  const highImpacts = ['VC', 'VI', 'VA', 'SC', 'SI', 'SA'].filter((k) => m[k] === 'H').length;
  const lowImpacts = ['VC', 'VI', 'VA', 'SC', 'SI', 'SA'].filter((k) => m[k] === 'L').length;
  if (highImpacts === 0 && lowImpacts === 0) return null;
  if (highImpacts >= 2 && m.AV === 'N' && m.PR === 'N' && (m.UI === 'N' || !m.UI)) return 'CRITICAL';
  if (highImpacts >= 1) return 'HIGH';
  if (lowImpacts >= 2) return 'MODERATE';
  return 'LOW';
}

function normalizeSeverityToken(raw) {
  const s = typeof raw === 'string' ? raw.trim().toUpperCase() : '';
  if (!s || !hasOwn(SEVERITY_RANK, s)) return null;
  return s === 'MEDIUM' ? 'MODERATE' : s;
}

function normalizeOsvSeverity(vuln) {
  const dbSpec = isPlainObject(vuln && vuln.database_specific) ? vuln.database_specific : {};
  const fromDb = normalizeSeverityToken(dbSpec.severity);
  if (fromDb) return fromDb;

  const ecoSpec = isPlainObject(vuln && vuln.ecosystem_specific) ? vuln.ecosystem_specific : {};
  const fromEco = normalizeSeverityToken(ecoSpec.severity);
  if (fromEco) return fromEco;

  if (Array.isArray(vuln && vuln.affected)) {
    let bestAff = null;
    for (const aff of vuln.affected) {
      if (!isPlainObject(aff) || !isPlainObject(aff.ecosystem_specific)) continue;
      const candidate = normalizeSeverityToken(aff.ecosystem_specific.severity);
      if (candidate && (!bestAff || SEVERITY_RANK[candidate] > SEVERITY_RANK[bestAff])) {
        bestAff = candidate;
      }
    }
    if (bestAff) return bestAff;
  }

  const sevArr = Array.isArray(vuln && vuln.severity) ? vuln.severity : [];
  let bestSev = null;
  for (const item of sevArr) {
    if (!isPlainObject(item)) continue;
    const score = String(item.score || '').trim();
    if (!score) continue;
    let label = null;
    const numeric = Number(score);
    if (Number.isFinite(numeric)) {
      label = scoreToSeverityLabel(numeric);
    } else if (/^CVSS:3\.[01]\//i.test(score)) {
      const v3 = computeCvssV3BaseScore(score);
      if (v3 !== null) label = scoreToSeverityLabel(v3);
    } else if (/^CVSS:4\.0\//i.test(score)) {
      label = classifyCvssV4Vector(score);
    }
    if (label && (!bestSev || SEVERITY_RANK[label] > SEVERITY_RANK[bestSev])) {
      bestSev = label;
    }
  }

  return bestSev || 'UNKNOWN';
}

function normalizeSafeSeverityVector(cvssEntry) {
  if (!isPlainObject(cvssEntry) || typeof cvssEntry.score !== 'string') return null;
  const rawType = typeof cvssEntry.type === 'string' && cvssEntry.type.trim()
    ? cvssEntry.type.trim().toUpperCase()
    : 'CVSS';
  const rawScore = cvssEntry.score.trim();
  const candidate = `${rawType}:${rawScore}`;
  if (candidate.length > 96 || !SAFE_CVSS_VECTOR_RE.test(candidate)) {
    return null;
  }
  return candidate;
}

function isMinimalBatchVuln(v) {
  if (!isPlainObject(v) || typeof v.id !== 'string') return false;
  const hasSummary = typeof v.summary === 'string' && v.summary.trim().length > 0;
  const hasDetails = typeof v.details === 'string' && v.details.trim().length > 0;
  const hasSeverity = Array.isArray(v.severity) && v.severity.length > 0;
  const hasDbSev = isPlainObject(v.database_specific) && typeof v.database_specific.severity === 'string';
  const hasEcoSev = isPlainObject(v.ecosystem_specific) && typeof v.ecosystem_specific.severity === 'string';
  return !hasSummary && !hasDetails && !hasSeverity && !hasDbSev && !hasEcoSev;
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
    let severityVector = null;
    if (Array.isArray(v.severity)) {
      for (const s of v.severity) {
        const candidate = normalizeSafeSeverityVector(s);
        if (candidate) {
          severityVector = candidate;
          break;
        }
      }
    }

    const rawModified = typeof v.modified === 'string' ? v.modified.trim() : '';
    const safeModified = rawModified && SAFE_ISO_TIMESTAMP_RE.test(rawModified) ? rawModified : null;

    const rawSummary =
      (typeof v.summary === 'string' && v.summary.trim()) ||
      (typeof v.details === 'string' && v.details.trim()) ||
      `${cleanId} advisory`;

    out.push({
      package: sanitizeUntrustedText(pkg.name, 160),
      version: sanitizeUntrustedText(pkg.version, 96),
      ecosystem: sanitizeUntrustedText(pkg.ecosystem, 32),
      id: cleanId,
      aliases,
      severity,
      ...(severityVector ? { severityVector } : {}),
      ...(safeModified ? { modified: safeModified } : {}),
      summary: fenceExternalPayload(rawSummary, {
        source: 'osv',
        maxBytes: MAX_FENCED_FIELD_BYTES,
      }),
    });
  }

  return out;
}

function buildOsvQueryBatches(pkgs, maxBatchItems, maxRequestBytes) {
  const batches = [];
  let current = [];
  // `{"queries":[]}` overhead is 14 bytes
  let currentBytes = 14;
  for (const pkg of pkgs) {
    const queryObj = {
      package: { name: pkg.name, ecosystem: pkg.ecosystem },
      version: pkg.version,
    };
    const itemBytes = Buffer.byteLength(JSON.stringify(queryObj), 'utf8') + 1;
    if (itemBytes + 14 > maxRequestBytes) {
      continue;
    }
    if (current.length > 0 && (current.length >= maxBatchItems || currentBytes + itemBytes > maxRequestBytes)) {
      batches.push(current);
      current = [];
      currentBytes = 14;
    }
    current.push(pkg);
    currentBytes += itemBytes;
  }
  if (current.length > 0) batches.push(current);
  return batches;
}

async function hydrateMinimalOsvVulns(baseUrl, rawVulnsByPkg, options) {
  const toHydrate = [];
  const seen = new Set();
  for (const { vulns } of rawVulnsByPkg) {
    if (!Array.isArray(vulns)) continue;
    for (const v of vulns) {
      if (!isMinimalBatchVuln(v)) continue;
      const cleanId = sanitizeUntrustedText(v.id, 64);
      if (!cleanId || !SAFE_ADVISORY_ID_RE.test(cleanId) || seen.has(cleanId)) continue;
      seen.add(cleanId);
      toHydrate.push(cleanId);
      if (toHydrate.length >= MAX_OSV_HYDRATE_VULNS) break;
    }
    if (toHydrate.length >= MAX_OSV_HYDRATE_VULNS) break;
  }
  if (toHydrate.length === 0) return new Map();

  const hydrated = new Map();
  for (const id of toHydrate) {
    const vulnUrl = `${baseUrl}/v1/vulns/${encodeURIComponent(id)}`;
    try {
      const res = await performAllowlistedFetch(
        vulnUrl,
        {
          method: 'GET',
          headers: { Accept: 'application/json' },
        },
        {
          expectedHost: ALLOWED_HOSTS.osv,
          fetchFn: options.fetchFn,
          timeoutMs: options.timeoutMs,
          maxResponseBytes: options.maxResponseBytes,
        }
      );
      if (!res.ok) continue;
      const parsed = safeJsonParse(res.bodyText);
      if (isPlainObject(parsed) && typeof parsed.id === 'string') {
        hydrated.set(id, parsed);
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
      // Fail soft: preserve minimal `{ id, modified }` record when hydration fails.
    }
  }
  return hydrated;
}

async function lookupOsvAdvisories(packages = [], options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const enclaveState = resolveEnclaveState(opts);
  if (enclaveState.enclave) {
    return buildEnclaveSkippedResult('osv', enclaveState);
  }

  const rawBaseUrl = typeof opts.baseUrl === 'string' && opts.baseUrl.trim()
    ? opts.baseUrl.trim()
    : `https://${ALLOWED_HOSTS.osv}`;
  const baseUrl = assertAllowlistedBaseUrl(rawBaseUrl, ALLOWED_HOSTS.osv);
  const useSingleEndpoint = opts.endpoint === 'query';
  const endpointUrl = assertAllowlistedUrl(
    `${baseUrl}/v1/${useSingleEndpoint ? 'query' : 'querybatch'}`,
    ALLOWED_HOSTS.osv
  );

  const inputList = Array.isArray(packages) ? packages : [];
  const maxBytes = normalizeByteBudget(opts.maxBytes, MAX_OUTPUT_BYTES);
  const batchSize = Math.max(1, Math.min(Number(opts.batchSize) || MAX_OSV_BATCH_SIZE, MAX_OSV_BATCH_SIZE));
  const maxNormalized = useSingleEndpoint ? batchSize : batchSize * 2;

  const normalized = [];
  const seenKeys = new Set();
  let capTruncated = false;
  for (const pkg of inputList) {
    const q = normalizeOsvQueryPackage(pkg);
    if (!q) continue;
    const key = `${q.ecosystem}::${q.name.toLowerCase()}::${q.version}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    if (normalized.length >= maxNormalized) {
      capTruncated = true;
      break;
    }
    normalized.push(q);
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
  let queriedCount = 0;

  if (useSingleEndpoint) {
    for (const pkg of normalized) {
      const bodyStr = JSON.stringify({
        package: { name: pkg.name, ecosystem: pkg.ecosystem },
        version: pkg.version,
      });
      if (Buffer.byteLength(bodyStr, 'utf8') > MAX_OSV_REQUEST_BYTES) continue;
      queriedCount += 1;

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
    const batches = buildOsvQueryBatches(normalized, batchSize, MAX_OSV_REQUEST_BYTES);
    const rawVulnsByPkg = [];

    for (const slice of batches) {
      const bodyStr = JSON.stringify({
        queries: slice.map((pkg) => ({
          package: { name: pkg.name, ecosystem: pkg.ecosystem },
          version: pkg.version,
        })),
      });
      queriedCount += slice.length;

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
          if (!isPlainObject(entry) || !Array.isArray(entry.vulns)) continue;
          rawVulnsByPkg.push({ pkg: slice[i], vulns: entry.vulns });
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

    const hydratedMap = opts.hydrateMinimal === false
      ? new Map()
      : await hydrateMinimalOsvVulns(baseUrl, rawVulnsByPkg, opts);

    for (const { pkg, vulns } of rawVulnsByPkg) {
      const mergedVulns = vulns.map((v) => {
        if (!isPlainObject(v) || typeof v.id !== 'string') return v;
        const cleanId = sanitizeUntrustedText(v.id, 64);
        const full = hydratedMap.get(cleanId);
        return full ? { ...v, ...full } : v;
      });
      advisories.push(...extractOsvAdvisoriesForPackage(pkg, mergedVulns));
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
    queried: queriedCount,
    totalAdvisories: advisories.length,
    results: advisories,
    ...(errors.length > 0 ? { errors: errors.slice(0, 10) } : {}),
    truncated: capTruncated,
  };

  return fitAdapterResultToBudget(envelope, 'results', maxBytes);
}

// ---------------------------------------------------------------------------
// 7. Read-Only MCP Connector Template Validation (`INV-16`)
// ---------------------------------------------------------------------------

const DEFAULT_MCP_TEMPLATES_PATH = path.join(__dirname, '..', 'templates', 'mcp-connectors.json');
const MAX_MCP_TEMPLATE_FILE_BYTES = 64 * 1024;
const MAX_MCP_CONNECTORS = 32;
const SAFE_CONNECTOR_ID_RE = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const ENV_VAR_NAME_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const SAFE_TOOL_NAME_RE = /^[a-z][a-z0-9_.:-]{1,63}$/;
const PUBLIC_HOSTNAME_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const ALLOWED_MCP_ROOT_KEYS = Object.freeze(
  new Set([
    'schemaVersion',
    'persona',
    'framing',
    'securityContract',
    'enclavePolicy',
    'connectors',
  ])
);
const ALLOWED_MCP_CONNECTOR_KEYS = Object.freeze(
  new Set([
    'id',
    'name',
    'description',
    'mode',
    'readOnly',
    'authMode',
    'requiredEnvVars',
    'optionalEnvVars',
    'enclaveAllowed',
    'allowedHosts',
    'maxResponseBytes',
    'fencingTag',
    'toolAllowlist',
    'mutatingToolsAllowed',
    'memoryWriteAuthority',
    'purpose',
  ])
);
const MCP_TOOL_ALIAS_FIELDS = Object.freeze(['tools', 'allowedTools', 'toolScopes', 'scopes']);
const MCP_TOOL_ALIAS_SET = Object.freeze(new Set(MCP_TOOL_ALIAS_FIELDS));
const MAX_MCP_PATH_LEN = 160;

const FORBIDDEN_PROTOTYPE_KEYS = Object.freeze(new Set(['__proto__', 'constructor', 'prototype']));

const FORBIDDEN_SECRET_FIELD_NAMES = Object.freeze(
  new Set([
    'env',
    'headers',
    'auth',
    'authorization',
    'credential',
    'credentials',
    'cookie',
    'cookies',
    'password',
    'passwd',
    'pwd',
    'secret',
    'token',
    'apikey',
    'api_key',
    'api-key',
    'secretkey',
    'secret_key',
    'secret-key',
    'accesstoken',
    'access_token',
    'access-token',
    'refreshtoken',
    'refresh_token',
    'refresh-token',
    'authtoken',
    'auth_token',
    'auth-token',
    'bearertoken',
    'bearer_token',
    'bearer-token',
    'privatekey',
    'private_key',
    'private-key',
    'clientsecret',
    'client_secret',
    'client-secret',
    'sessiontoken',
    'session_token',
    'session-token',
    'webhooksecret',
    'webhook_secret',
    'webhook-secret',
  ])
);

const READONLY_TOOL_VERBS = Object.freeze(
  new Set([
    'get',
    'list',
    'search',
    'query',
    'read',
    'fetch',
    'lookup',
    'describe',
    'inspect',
    'check',
    'verify',
    'show',
    'head',
    'stat',
    'count',
    'resolve',
    'find',
    'view',
    'status',
    'diff',
    'compare',
  ])
);

const MUTATING_TOOL_TOKENS = Object.freeze(
  new Set([
    'create',
    'delete',
    'del',
    'remove',
    'rm',
    'destroy',
    'drop',
    'purge',
    'erase',
    'wipe',
    'revoke',
    'cancel',
    'refund',
    'charge',
    'pay',
    'transfer',
    'payout',
    'capture',
    'void',
    'update',
    'upsert',
    'edit',
    'modify',
    'mutate',
    'patch',
    'put',
    'post',
    'write',
    'set',
    'add',
    'append',
    'insert',
    'push',
    'commit',
    'merge',
    'rebase',
    'close',
    'reopen',
    'approve',
    'dismiss',
    'comment',
    'label',
    'assign',
    'unassign',
    'lock',
    'unlock',
    'archive',
    'unarchive',
    'exec',
    'execute',
    'run',
    'eval',
    'shell',
    'spawn',
    'invoke',
    'trigger',
    'dispatch',
    'deploy',
    'publish',
    'release',
    'rotate',
    'issue',
    'mint',
    'grant',
    'sudo',
    'admin',
    'send',
    'upload',
    'submit',
    'terminate',
    'kill',
    'reset',
    'overwrite',
    'truncate',
    'apply',
    'install',
    'enable',
    'disable',
    'unlink',
    'rename',
    'move',
    'sign',
    'notify',
    'broadcast',
    'withdraw',
    'bill',
    'invoice',
  ])
);

const COMPOUND_MUTATING_ROOTS = Object.freeze([
  'create',
  'delete',
  'remove',
  'destroy',
  'drop',
  'purge',
  'erase',
  'wipe',
  'revoke',
  'cancel',
  'refund',
  'charge',
  'transfer',
  'payout',
  'update',
  'upsert',
  'modify',
  'mutate',
  'patch',
  'write',
  'append',
  'insert',
  'push',
  'commit',
  'merge',
  'rebase',
  'exec',
  'execute',
  'spawn',
  'invoke',
  'trigger',
  'dispatch',
  'deploy',
  'publish',
  'release',
  'rotate',
  'grant',
  'sudo',
  'admin',
  'send',
  'upload',
  'submit',
  'terminate',
  'kill',
  'reset',
  'overwrite',
  'truncate',
  'apply',
  'install',
  'enable',
  'disable',
  'unlink',
  'rename',
  'broadcast',
  'withdraw',
  'invoice',
]);

const MCP_EXTRA_SECRET_CHECKS = Object.freeze([
  {
    kind: 'test-or-vendor-token',
    regex: /\b(?:sk|rk|pk)_test_[A-Za-z0-9]{16,}\b|\b(?:whsec|glpat|sbp|hf)_[A-Za-z0-9_-]{16,}\b|\bsq0(?:atp|csp)-[A-Za-z0-9_-]{16,}\b|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/,
  },
  {
    kind: 'jwt-literal',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  },
  {
    kind: 'auth-header-literal',
    regex: /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/i,
  },
  {
    kind: 'inline-secret-assignment',
    regex: /\b(?:password|passwd|pwd|secret|client[_-]?secret|private[_-]?key|api[_-]?key|access[_-]?token|auth[_-]?token|session[_-]?token|token|jwt|bearer)\s*[:=]\s*["'`]?[^\s"'`,;<>]{8,}/i,
  },
  {
    kind: 'inline-env-secret-assignment',
    regex: /\b[A-Z][A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD)\s*[:=]\s*["'`]?[^\s"'`,;<>]{8,}/,
  },
  {
    kind: 'url-credentials',
    regex: /\b[a-z][a-z0-9+.-]*:\/\/[^/\s@]+:[^/\s@]+@/i,
  },
]);

function detectEmbeddedSecretInString(rawText) {
  if (typeof rawText !== 'string' || !rawText) return null;

  const inspectCandidate = (candidate, prefix = '') => {
    const ledgerHit = findSensitiveMatch(candidate);
    if (ledgerHit && (ledgerHit.kind === 'secret' || ledgerHit.kind === 'base64-secret')) {
      return { kind: prefix ? `${prefix}${ledgerHit.kind}` : ledgerHit.kind };
    }
    for (const check of MCP_EXTRA_SECRET_CHECKS) {
      if (check.regex.test(candidate)) {
        return { kind: prefix ? `${prefix}${check.kind}` : check.kind };
      }
    }
    return null;
  };

  const direct = inspectCandidate(rawText);
  if (direct) return direct;

  const unescaped = unescapeJsonText(rawText);
  if (unescaped !== rawText) {
    const escapedHit = inspectCandidate(unescaped, 'escaped-');
    if (escapedHit) return escapedHit;
  }

  for (const source of unescaped !== rawText ? [rawText, unescaped] : [rawText]) {
    for (const decoded of extractBase64DecodedStrings(source)) {
      const b64Hit = inspectCandidate(decoded, 'base64-');
      if (b64Hit) return b64Hit;
    }
  }

  return null;
}

function formatSafeMcpPath(parentPath, segment) {
  const safeSeg =
    typeof segment === 'string' &&
    segment.length > 0 &&
    segment.length <= 48 &&
    /^[A-Za-z0-9_$-]+$/.test(segment) &&
    !detectEmbeddedSecretInString(segment)
      ? segment
      : '[redacted-key]';
  const joined = `${parentPath}.${safeSeg}`;
  return joined.length <= MAX_MCP_PATH_LEN ? joined : `${joined.slice(0, MAX_MCP_PATH_LEN - 3)}...`;
}

function validateMcpToolName(toolName) {
  if (typeof toolName !== 'string' || !toolName.trim()) {
    return { ok: false, reason: 'tool name must be a non-empty string' };
  }
  const trimmed = toolName.trim();
  // Never echo raw untrusted tokens in validator diagnostics (INV-16).
  if (detectEmbeddedSecretInString(trimmed)) {
    return { ok: false, reason: 'tool scope contains embedded secret material (INV-16)' };
  }
  if (trimmed.includes('*') || trimmed.includes('?')) {
    return { ok: false, reason: 'wildcard tool scope is prohibited' };
  }
  if (!SAFE_TOOL_NAME_RE.test(trimmed)) {
    return { ok: false, reason: 'tool name contains disallowed characters' };
  }

  const tokens = trimmed
    .toLowerCase()
    .split(/[_.:/-]+/)
    .filter(Boolean);
  if (tokens.length === 0) {
    return { ok: false, reason: 'tool name must contain valid tokens' };
  }

  for (const tok of tokens) {
    if (MUTATING_TOOL_TOKENS.has(tok)) {
      return {
        ok: false,
        reason: `mutating tool scope (token "${tok}") is prohibited`,
      };
    }
    for (const root of COMPOUND_MUTATING_ROOTS) {
      if (tok.length > root.length && (tok.startsWith(root) || tok.endsWith(root))) {
        return {
          ok: false,
          reason: `mutating compound tool scope (verb "${root}") is prohibited`,
        };
      }
    }
  }
  if (!READONLY_TOOL_VERBS.has(tokens[0])) {
    return {
      ok: false,
      reason: 'tool scope must begin with an approved read-only verb',
    };
  }
  return { ok: true };
}

function validateMcpAllowedHost(host) {
  if (typeof host !== 'string' || !host.trim()) {
    return { ok: false, reason: 'allowedHosts entry must be a non-empty hostname string' };
  }
  const normalized = host.trim().toLowerCase();
  if (
    detectEmbeddedSecretInString(host) ||
    normalized !== host ||
    normalized.includes('://') ||
    normalized.includes('/') ||
    normalized.includes(':') ||
    normalized.includes('@') ||
    normalized.includes('*') ||
    /[\x00-\x1f\x7f\s\\]/.test(normalized) ||
    isDisallowedIpOrLocalHost(normalized) ||
    !PUBLIC_HOSTNAME_RE.test(normalized)
  ) {
    return {
      ok: false,
      reason: 'invalid or non-public hostname in allowedHosts',
    };
  }
  return { ok: true };
}

function scanMcpTemplateTree(node, nodePath, errors, seen = new WeakSet(), depth = 0) {
  if (errors.length >= 64) return;
  const safePath = nodePath.length <= MAX_MCP_PATH_LEN ? nodePath : `${nodePath.slice(0, MAX_MCP_PATH_LEN - 3)}...`;
  if (depth > MAX_JSON_DEPTH) {
    errors.push({
      code: 'MCP_TEMPLATE_DEPTH_EXCEEDED',
      path: safePath,
      message: `Template nesting exceeds maximum depth (${MAX_JSON_DEPTH})`,
    });
    return;
  }

  if (typeof node === 'string') {
    const secretHit = detectEmbeddedSecretInString(node);
    if (secretHit) {
      errors.push({
        code: 'MCP_EMBEDDED_SECRET',
        path: safePath,
        message: `Embedded secret literal (${secretHit.kind}) is prohibited by INV-16 at ${safePath}`,
      });
      return;
    }
    const sensitive = findSensitiveMatch(node);
    if (sensitive && (sensitive.kind === 'local-path' || sensitive.kind === 'internal-hostname')) {
      errors.push({
        code: 'MCP_SENSITIVE_LOCATION',
        path: safePath,
        message: `Sensitive ${sensitive.kind} is prohibited in declarative MCP templates at ${safePath}`,
      });
    }
    return;
  }

  if (!node || typeof node !== 'object') return;
  if (seen.has(node)) {
    errors.push({
      code: 'MCP_TEMPLATE_CIRCULAR',
      path: safePath,
      message: `Circular reference detected at ${safePath}`,
    });
    return;
  }
  seen.add(node);

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) {
      if (errors.length >= 64) break;
      const elemPath = `${safePath}[${i}]`;
      scanMcpTemplateTree(
        node[i],
        elemPath.length <= MAX_MCP_PATH_LEN ? elemPath : `${elemPath.slice(0, MAX_MCP_PATH_LEN - 3)}...`,
        errors,
        seen,
        depth + 1
      );
    }
    return;
  }

  for (const key of Object.getOwnPropertyNames(node)) {
    if (errors.length >= 64) break;
    if (FORBIDDEN_PROTOTYPE_KEYS.has(key)) {
      const protoPath = `${safePath}.${key}`;
      errors.push({
        code: 'MCP_FORBIDDEN_KEY',
        path: protoPath.length <= MAX_MCP_PATH_LEN ? protoPath : `${protoPath.slice(0, MAX_MCP_PATH_LEN - 3)}...`,
        message: `Forbidden prototype key "${key}" rejected at ${safePath}`,
      });
      continue;
    }
    // Check secret patterns in key name BEFORE constructing childPath so raw secrets are NEVER echoed.
    const keySecret = detectEmbeddedSecretInString(key);
    const childPath = keySecret ? `${safePath}.[redacted-key]` : formatSafeMcpPath(safePath, key);
    if (keySecret) {
      errors.push({
        code: 'MCP_EMBEDDED_SECRET',
        path: childPath,
        message: `Embedded secret literal (${keySecret.kind}) in key name is prohibited by INV-16 at ${safePath}`,
      });
    }
    if (FORBIDDEN_SECRET_FIELD_NAMES.has(key.toLowerCase())) {
      errors.push({
        code: 'MCP_EMBEDDED_SECRET_FIELD',
        path: childPath,
        message: `Secret-bearing field is prohibited by INV-16 at ${childPath} (use env-var names in requiredEnvVars/optionalEnvVars only)`,
      });
    }
    scanMcpTemplateTree(node[key], childPath, errors, seen, depth + 1);
  }
}

function validateMcpConnectorTemplates(input, options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const errors = [];
  let doc = null;
  let sourcePath = null;

  const buildResult = (connectorIds = []) => {
    const base = {
      ok: errors.length === 0,
      framing: REQUIRED_FRAMING,
      schemaVersion: doc && typeof doc.schemaVersion === 'number' ? doc.schemaVersion : null,
      connectorCount: connectorIds.length,
      connectors: connectorIds.slice(0, MAX_MCP_CONNECTORS),
      ...(sourcePath ? { templateFile: path.basename(sourcePath) } : {}),
      errors: errors.slice(0, 32),
    };
    return fitAdapterResultToBudget(base, 'errors', MAX_OUTPUT_BYTES);
  };

  // Resolve whether caller passed a file path, an options bag, an in-memory template object, or nothing.
  let templateObj = null;
  if (input === undefined || input === null) {
    sourcePath = typeof opts.templatePath === 'string'
      ? opts.templatePath
      : (typeof opts.filePath === 'string' ? opts.filePath : DEFAULT_MCP_TEMPLATES_PATH);
  } else if (typeof input === 'string') {
    sourcePath = input;
  } else if (isPlainObject(input)) {
    if (
      !Object.prototype.hasOwnProperty.call(input, 'connectors') &&
      (typeof input.templatePath === 'string' || typeof input.filePath === 'string')
    ) {
      sourcePath = input.templatePath || input.filePath;
    } else if (
      !Object.prototype.hasOwnProperty.call(input, 'connectors') &&
      input.template !== undefined
    ) {
      templateObj = input.template;
    } else {
      templateObj = input;
    }
  } else {
    errors.push({
      code: 'MCP_TEMPLATE_INVALID_INPUT',
      message: 'MCP connector template input must be a file path or plain JSON object',
    });
    return buildResult([]);
  }

  if (sourcePath !== null) {
    let rawText;
    try {
      rawText = readRegularFileSafe(sourcePath, {
        maxBytes: MAX_MCP_TEMPLATE_FILE_BYTES,
        encoding: 'utf8',
        label: 'mcp-connectors.json',
      });
    } catch (err) {
      errors.push({
        code: (err && err.code) || 'MCP_TEMPLATE_READ_ERROR',
        message: scrubString((err && err.message) || 'Failed to read MCP connector templates file', 160),
      });
      return buildResult([]);
    }

    const rawSecretHit = detectEmbeddedSecretInString(rawText);
    if (rawSecretHit) {
      errors.push({
        code: 'MCP_EMBEDDED_SECRET',
        path: '$',
        message: `Embedded secret literal (${rawSecretHit.kind}) detected in raw template file (INV-16)`,
      });
    }

    try {
      const parsed = JSON.parse(rawText);
      assertJsonDepth(parsed, MAX_JSON_DEPTH);
      doc = parsed;
    } catch (err) {
      // Never echo raw JSON syntax snippets that may contain unparsed secret tokens.
      const isDepth = err && err.code === 'ADAPTER_PARSE_ERROR';
      errors.push({
        code: 'MCP_TEMPLATE_PARSE_ERROR',
        message: isDepth ? err.message : 'Invalid JSON syntax in MCP connector templates',
      });
      return buildResult([]);
    }
  } else {
    doc = templateObj;
  }

  if (!isPlainObject(doc)) {
    errors.push({
      code: 'MCP_TEMPLATE_INVALID_ROOT',
      message: 'MCP connector templates root must be a plain JSON object',
    });
    return buildResult([]);
  }

  // Deep scan entire object tree for INV-16 zero-secret compliance & prototype-pollution resistance.
  scanMcpTemplateTree(doc, '$', errors);

  // Strict root schema key allowlist (fail closed on unknown fields).
  for (const rootKey of Object.getOwnPropertyNames(doc)) {
    if (
      FORBIDDEN_PROTOTYPE_KEYS.has(rootKey) ||
      FORBIDDEN_SECRET_FIELD_NAMES.has(rootKey.toLowerCase()) ||
      ALLOWED_MCP_ROOT_KEYS.has(rootKey)
    ) {
      continue;
    }
    const keyPath = formatSafeMcpPath('$', rootKey);
    errors.push({
      code: 'MCP_UNKNOWN_FIELD',
      path: keyPath,
      message: `Unrecognized top-level template field is prohibited by strict INV-16 schema at ${keyPath}`,
    });
  }

  if (doc.schemaVersion !== 1) {
    errors.push({
      code: 'MCP_SCHEMA_VERSION_INVALID',
      path: '$.schemaVersion',
      message: 'schemaVersion must strictly equal 1',
    });
  }
  if (doc.framing !== REQUIRED_FRAMING) {
    errors.push({
      code: 'MCP_FRAMING_INVALID',
      path: '$.framing',
      message: `framing must strictly equal "${REQUIRED_FRAMING}"`,
    });
  }

  if (!Array.isArray(doc.connectors) || doc.connectors.length === 0) {
    errors.push({
      code: 'MCP_CONNECTORS_MISSING',
      path: '$.connectors',
      message: 'connectors must be a non-empty array',
    });
    return buildResult([]);
  }
  if (doc.connectors.length > MAX_MCP_CONNECTORS) {
    errors.push({
      code: 'MCP_CONNECTORS_TOO_MANY',
      path: '$.connectors',
      message: `connectors exceeds maximum allowed count (${MAX_MCP_CONNECTORS})`,
    });
  }

  const seenIds = new Set();
  const connectorIds = [];
  const connectorLimit = Math.min(doc.connectors.length, MAX_MCP_CONNECTORS);

  for (let i = 0; i < connectorLimit; i += 1) {
    const conn = doc.connectors[i];
    const basePath = `$.connectors[${i}]`;
    if (!isPlainObject(conn)) {
      errors.push({
        code: 'MCP_CONNECTOR_INVALID',
        path: basePath,
        message: `Connector at ${basePath} must be a plain object`,
      });
      continue;
    }

    // Strict connector schema key allowlist (fail closed on unknown fields such as httpHeaders, args, extraTools).
    for (const connKey of Object.getOwnPropertyNames(conn)) {
      if (
        FORBIDDEN_PROTOTYPE_KEYS.has(connKey) ||
        FORBIDDEN_SECRET_FIELD_NAMES.has(connKey.toLowerCase()) ||
        MCP_TOOL_ALIAS_SET.has(connKey) ||
        ALLOWED_MCP_CONNECTOR_KEYS.has(connKey)
      ) {
        continue;
      }
      const keyPath = formatSafeMcpPath(basePath, connKey);
      errors.push({
        code: 'MCP_UNKNOWN_FIELD',
        path: keyPath,
        message: `Unrecognized connector field is prohibited by strict INV-16 schema at ${keyPath}`,
      });
    }

    const connId = typeof conn.id === 'string' ? conn.id.trim() : '';
    if (!connId || !SAFE_CONNECTOR_ID_RE.test(connId)) {
      errors.push({
        code: 'MCP_CONNECTOR_ID_INVALID',
        path: `${basePath}.id`,
        message: `Connector id at ${basePath} must match ${SAFE_CONNECTOR_ID_RE}`,
      });
    } else if (seenIds.has(connId)) {
      errors.push({
        code: 'MCP_CONNECTOR_ID_DUPLICATE',
        connectorId: connId,
        path: `${basePath}.id`,
        message: `Duplicate connector id "${connId}"`,
      });
    } else {
      seenIds.add(connId);
      connectorIds.push(connId);
    }

    // Strict Enclave Gate: external MCP connectors MUST NOT be enabled inside enclaves.
    if (conn.enclaveAllowed !== false) {
      errors.push({
        code: 'MCP_ENCLAVE_NOT_DISABLED',
        ...(connId ? { connectorId: connId } : {}),
        path: `${basePath}.enclaveAllowed`,
        message: `Connector "${connId || i}" must set enclaveAllowed: false`,
      });
    }

    // Strict Read-Only Enforcement.
    if (conn.readOnly !== true) {
      errors.push({
        code: 'MCP_NOT_READ_ONLY',
        ...(connId ? { connectorId: connId } : {}),
        path: `${basePath}.readOnly`,
        message: `Connector "${connId || i}" must set readOnly: true`,
      });
    }
    if (conn.mode !== undefined && conn.mode !== 'read-only') {
      errors.push({
        code: 'MCP_MODE_NOT_READ_ONLY',
        ...(connId ? { connectorId: connId } : {}),
        path: `${basePath}.mode`,
        message: `Connector "${connId || i}" mode must be "read-only"`,
      });
    }
    if (conn.mutatingToolsAllowed !== undefined && conn.mutatingToolsAllowed !== false) {
      errors.push({
        code: 'MCP_MUTATING_TOOLS_ENABLED',
        ...(connId ? { connectorId: connId } : {}),
        path: `${basePath}.mutatingToolsAllowed`,
        message: `Connector "${connId || i}" must set mutatingToolsAllowed: false`,
      });
    }

    // Strict Context Budget & Untrusted Data Fencing.
    if (
      typeof conn.maxResponseBytes !== 'number' ||
      !Number.isInteger(conn.maxResponseBytes) ||
      conn.maxResponseBytes < 256 ||
      conn.maxResponseBytes > HARD_MAX_FENCED_BYTES
    ) {
      errors.push({
        code: 'MCP_MAX_RESPONSE_BYTES_INVALID',
        ...(connId ? { connectorId: connId } : {}),
        path: `${basePath}.maxResponseBytes`,
        message: `Connector "${connId || i}" maxResponseBytes must be an integer between 256 and ${HARD_MAX_FENCED_BYTES}`,
      });
    }
    if (conn.fencingTag !== FENCE_TAG) {
      errors.push({
        code: 'MCP_FENCING_TAG_INVALID',
        ...(connId ? { connectorId: connId } : {}),
        path: `${basePath}.fencingTag`,
        message: `Connector "${connId || i}" fencingTag must strictly equal "${FENCE_TAG}"`,
      });
    }
    if (
      conn.memoryWriteAuthority !== undefined &&
      conn.memoryWriteAuthority !== 'block-preferences-and-learned-skills'
    ) {
      errors.push({
        code: 'MCP_MEMORY_AUTHORITY_INVALID',
        ...(connId ? { connectorId: connId } : {}),
        path: `${basePath}.memoryWriteAuthority`,
        message: `Connector "${connId || i}" memoryWriteAuthority must equal "block-preferences-and-learned-skills"`,
      });
    }

    // INV-16: Validate env-var-name-only references (requiredEnvVars & optionalEnvVars).
    for (const envField of ['requiredEnvVars', 'optionalEnvVars']) {
      const list = conn[envField];
      if (envField === 'requiredEnvVars' && !Array.isArray(list)) {
        errors.push({
          code: 'MCP_ENV_VARS_INVALID',
          ...(connId ? { connectorId: connId } : {}),
          path: `${basePath}.${envField}`,
          message: `Connector "${connId || i}" ${envField} must be an array of env-var names`,
        });
        continue;
      }
      if (list === undefined) continue;
      if (!Array.isArray(list)) {
        errors.push({
          code: 'MCP_ENV_VARS_INVALID',
          ...(connId ? { connectorId: connId } : {}),
          path: `${basePath}.${envField}`,
          message: `Connector "${connId || i}" ${envField} must be an array of env-var names`,
        });
        continue;
      }
      for (let j = 0; j < list.length; j += 1) {
        const varName = list[j];
        if (typeof varName !== 'string' || !ENV_VAR_NAME_RE.test(varName)) {
          errors.push({
            code: 'MCP_INVALID_ENV_VAR_NAME',
            ...(connId ? { connectorId: connId } : {}),
            path: `${basePath}.${envField}[${j}]`,
            message: `Connector "${connId || i}" ${envField}[${j}] must be an UPPER_SNAKE_CASE env-var name only (no values or secrets)`,
          });
        }
      }
    }

    // Validate strict read-only toolAllowlist (and reject any smuggled alias tool lists).
    if (!Array.isArray(conn.toolAllowlist) || conn.toolAllowlist.length === 0) {
      errors.push({
        code: 'MCP_TOOL_ALLOWLIST_MISSING',
        ...(connId ? { connectorId: connId } : {}),
        path: `${basePath}.toolAllowlist`,
        message: `Connector "${connId || i}" must declare a non-empty read-only toolAllowlist`,
      });
    } else {
      for (let j = 0; j < conn.toolAllowlist.length; j += 1) {
        const check = validateMcpToolName(conn.toolAllowlist[j]);
        if (!check.ok) {
          errors.push({
            code: 'MCP_MUTATING_TOOL_SCOPE',
            ...(connId ? { connectorId: connId } : {}),
            path: `${basePath}.toolAllowlist[${j}]`,
            message: `Connector "${connId || i}": ${check.reason}`,
          });
        }
      }
    }

    for (const aliasField of MCP_TOOL_ALIAS_FIELDS) {
      if (conn[aliasField] !== undefined) {
        const aliasList = Array.isArray(conn[aliasField]) ? conn[aliasField] : [conn[aliasField]];
        let aliasHadMutating = false;
        for (let j = 0; j < aliasList.length; j += 1) {
          const check = validateMcpToolName(aliasList[j]);
          if (!check.ok) {
            aliasHadMutating = true;
            errors.push({
              code: 'MCP_MUTATING_TOOL_SCOPE',
              ...(connId ? { connectorId: connId } : {}),
              path: `${basePath}.${aliasField}[${j}]`,
              message: `Connector "${connId || i}" (${aliasField}): ${check.reason}`,
            });
          }
        }
        if (!aliasHadMutating) {
          errors.push({
            code: 'MCP_UNKNOWN_FIELD',
            ...(connId ? { connectorId: connId } : {}),
            path: `${basePath}.${aliasField}`,
            message: `Connector "${connId || i}": alias field "${aliasField}" is prohibited (use toolAllowlist only)`,
          });
        }
      }
    }

    // Validate public HTTPS host allowlist per connector.
    if (!Array.isArray(conn.allowedHosts) || conn.allowedHosts.length === 0) {
      errors.push({
        code: 'MCP_ALLOWED_HOSTS_MISSING',
        ...(connId ? { connectorId: connId } : {}),
        path: `${basePath}.allowedHosts`,
        message: `Connector "${connId || i}" must declare a non-empty allowedHosts array`,
      });
    } else {
      for (let j = 0; j < conn.allowedHosts.length; j += 1) {
        const hostCheck = validateMcpAllowedHost(conn.allowedHosts[j]);
        if (!hostCheck.ok) {
          errors.push({
            code: 'MCP_INVALID_HOST',
            ...(connId ? { connectorId: connId } : {}),
            path: `${basePath}.allowedHosts[${j}]`,
            message: `Connector "${connId || i}": ${hostCheck.reason}`,
          });
        }
      }
    }
  }

  return buildResult(connectorIds);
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
  DEFAULT_MCP_TEMPLATES_PATH,
  resolveEnclaveState,
  assertAllowlistedUrl,
  assertAllowlistedBaseUrl,
  sanitizeUntrustedText,
  fenceExternalPayload,
  fitAdapterResultToBudget,
  normalizeClearlyDefinedCoordinate,
  normalizeOsvQueryPackage,
  lookupClearlyDefined,
  lookupOsvAdvisories,
  validateMcpConnectorTemplates,
};
