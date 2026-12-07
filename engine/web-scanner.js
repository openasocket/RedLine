#!/usr/bin/env node
'use strict';
// RedLine Authorization-Gated, Enclave-Safe 3-Pass Privacy Web Scanner & SARIF v2.1.0 Emitter
// (`engine/web-scanner.js`).
//
// Executes a deterministic 3-pass privacy audit against a live web target:
//   - Pass 1 (Pre-Consent Load): Outbound third-party trackers/scripts, Set-Cookie / browser
//     cookies, storage keys, and cookie security attributes before any consent interaction.
//   - Pass 2 (Sec-GPC: 1 & Opt-Out Check): Re-loads with `Sec-GPC: 1`, probes
//     `/.well-known/gpc.json`, and checks privacy-relevant HTTP headers.
//   - Pass 3 (Live Policy-Matches-Site Drift): Discovers & fetches live Privacy/Cookie/Terms
//     pages (bounded bytes, fenced in `<untrusted_external_human_data source="web-target">`),
//     diffs disclosures & zero-tracking claims against wire-observed trackers & cookies, and
//     checks for Privacy Policy / Do Not Sell or Share / DSAR surfaces.
//
// Security, Authorization, SSRF & Context-Budget Invariants:
//   1. Enclave hard-block: Automatically refuses ALL scans whenever `--enclave`,
//      `REDLINE_ENCLAVE=1`, `CREW_ENCLAVE=1`, or regulated `.redline.json` compartment
//      (`cmmc`, `finsec`, `hipaa`) is active. Never touches network or browser in enclave.
//   2. Target authorization gate (mirroring TinFoil `dast-gate.js`): Loopback targets
//      (`localhost`, `127.0.0.1`, `::1`) are allowed by default; any non-loopback target
//      MUST fail closed unless explicit `--authorized` or `--scope-file <path>` matches.
//   3. SSRF & cloud-metadata defense: Rejects non-`http:`/`https:` schemes, userinfo creds,
//      and blocks cloud metadata / link-local / unspecified / multicast IPs & hostnames
//      (`169.254.169.254`, `::ffff:169.254.169.254`, `metadata.google.internal`,
//      `metadata.goog`, `instance-data`, `instance-data.ec2.internal`, `169.254.0.0/16`,
//      `fe80::/10`, `fd00:ec2::254`, etc.) even when `--authorized` is supplied.
//   4. Headless Chromium safety: Any Chromium/Playwright launch uses `shell: false`,
//      scrubbed child env (`scrubChildEnv`), ephemeral incognito context, and strictly passes
//      `--use-mock-keychain` and `--password-store=basic`.
//   5. Untrusted web content fencing: All fetched HTML, headers, policy pages, and script /
//      cookie strings are sanitized and wrapped in
//      `<untrusted_external_human_data source="web-target" untrusted_data="true">` before
//      inspection or emission.
//   6. Context footprint cap: Default CLI stdout is compact JSON strictly `<= 8192` UTF-8
//      bytes; full evidence and oversized SARIF reports write atomically to
//      `.local/redline-web/` or `--out <path>` via `lib/fs-safe.js` (`O_NOFOLLOW`).

const dns = require('node:dns');
const fs = require('node:fs');
const { createRequire } = require('node:module');
const net = require('node:net');
const path = require('node:path');

const {
  isPlainObject,
  makeSafeError,
  assertNoSymlinkAncestors,
  atomicWriteFileSafe,
  readRegularFileSafe,
  readJsonObjectSafe,
} = require('../lib/fs-safe');
const {
  REQUIRED_FRAMING,
  sanitizeText,
} = require('../hooks/ledger');
const { buildRedlineReview } = require('../hooks/scanner');
const { scrubChildEnv, findExecutable } = require('../scripts/install-tools');
const {
  MAX_QUERY_OUTPUT_BYTES,
  sha256Hex,
  scrubString,
  enforceOutputBudget,
} = require('./datasets');
const {
  resolveEnclaveState,
  sanitizeUntrustedText,
  fenceExternalPayload,
} = require('./external-adapters');
const {
  RULESET_VERSION,
  generateWebRulesBlob,
} = require('./web-rules-blob');
const { stripCommentsPreserveLines } = require('./privacy-controls');

const SCANNER_NAME = 'RedLine Web Privacy Scanner';
const SCANNER_VERSION = RULESET_VERSION;
const SCANNER_INFO_URI = 'https://thecrewis.here/redline';
const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
const SARIF_VERSION = '2.1.0';

const MAX_OUTPUT_BYTES = Math.min(MAX_QUERY_OUTPUT_BYTES, 8192);
const DEFAULT_TIMEOUT_MS = 10000;
const MAX_TIMEOUT_MS = 20000;
const MIN_TIMEOUT_MS = 100;
const MAX_HTML_BYTES = 512 * 1024; // 512 KiB max main HTML page
const MAX_POLICY_BYTES = 256 * 1024; // 256 KiB max policy document
const MAX_GPC_JSON_BYTES = 32 * 1024; // 32 KiB max /.well-known/gpc.json
const MAX_SCOPE_FILE_BYTES = 256 * 1024;
const MAX_POLICY_PAGES_FETCHED = 3;
const MAX_SAME_ORIGIN_SCRIPTS_FETCHED = 4;
const MAX_SCRIPT_BYTES = 128 * 1024; // 128 KiB max same-origin JS bundle
const DEFAULT_ARTIFACT_DIR_REL = path.join('.local', 'redline-web');
const WEB_FENCE_SOURCE = 'web-target';

const LOOPBACK_HOSTS = Object.freeze(new Set(['localhost', '127.0.0.1', '::1', '[::1]']));
const BLOCKED_METADATA_HOSTNAMES = Object.freeze(new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  'instance-data.ec2.internal',
  'metadata.azure.internal',
  'metadata.aws.internal',
]));
const BLOCKED_METADATA_SUFFIXES = Object.freeze([
  '.metadata.google.internal',
  '.metadata.goog',
  '.instance-data.ec2.internal',
]);

const CHROMIUM_REQUIRED_ARGS = Object.freeze([
  '--headless=new',
  '--use-mock-keychain',
  '--password-store=basic',
  '--no-first-run',
  '--no-default-browser-check',
  '--disable-background-networking',
  '--disable-sync',
  '--disable-extensions',
  '--incognito',
]);

const CHROMIUM_BENIGN_EXTRA_ARG_PATTERNS = Object.freeze([
  /^--window-size=\d{2,4},\d{2,4}$/,
  /^--lang=[A-Za-z0-9_-]{2,16}$/,
  /^--disable-gpu$/,
  /^--mute-audio$/,
]);

const CHROMIUM_ENV_ALLOWLIST = Object.freeze([
  'PATH',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'TZ',
  'TMPDIR',
  'TEMP',
  'TMP',
  'DISPLAY',
  'WAYLAND_DISPLAY',
  'XDG_RUNTIME_DIR',
  'SYSTEMROOT',
  'COMSPEC',
]);

const VALID_SAMESITE_MAP = Object.freeze({
  strict: 'Strict',
  lax: 'Lax',
  none: 'None',
});

const MAX_CAPTURED_REQUEST_URLS = 256;

const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

// ---------------------------------------------------------------------------
// 1. Target URL Validation, SSRF/Metadata Defense & Authorization Gate
// ---------------------------------------------------------------------------

function normalizeHostname(hostname) {
  return String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
}

function parseIpv4Octets(ip) {
  const parts = String(ip || '').trim().split('.');
  if (parts.length !== 4) return null;
  const nums = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

function parseIpv6Hextets(rawIp) {
  let ip = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip || !net.isIPv6(ip)) return null;

  const lastColon = ip.lastIndexOf(':');
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes('.')) {
    const octets = parseIpv4Octets(ip.slice(lastColon + 1));
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    ip = `${ip.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = ip.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;

  const full = [...left, ...Array(missing).fill('0'), ...right];
  if (full.length !== 8) return null;

  const hextets = [];
  for (const part of full) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    hextets.push(parseInt(part, 16));
  }
  return hextets;
}

function hextetsToIpv4(hi, lo) {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

function classifyIpAddress(rawIp) {
  const ip = normalizeHostname(rawIp);
  if (!ip) return { kind: 'invalid', blocked: true, reason: 'Empty IP address' };

  if (net.isIPv4(ip)) {
    const octets = parseIpv4Octets(ip);
    if (!octets) return { kind: 'invalid', blocked: true, reason: `Invalid IPv4 (${ip})` };
    const [a, b, c, d] = octets;
    if (a === 0) return { kind: 'unspecified', blocked: true, reason: `Blocked unspecified IPv4 (${ip})` };
    if (a === 127) return { kind: 'loopback', blocked: false, loopback: true };
    if (a === 169 && b === 254) {
      return { kind: 'metadata-link-local', blocked: true, reason: `Blocked cloud metadata / link-local IP (${ip})` };
    }
    if (a === 100 && b === 100 && c === 100 && d === 200) {
      return { kind: 'metadata-cloud', blocked: true, reason: `Blocked cloud metadata IP (${ip})` };
    }
    if (a >= 224) {
      return { kind: 'multicast-reserved', blocked: true, reason: `Blocked multicast/reserved IP (${ip})` };
    }
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
      return { kind: 'rfc1918', blocked: false, privateNetwork: true };
    }
    return { kind: 'public-ipv4', blocked: false };
  }

  if (net.isIPv6(ip)) {
    const h = parseIpv6Hextets(ip);
    if (!h) return { kind: 'invalid', blocked: true, reason: `Invalid IPv6 (${ip})` };
    const prefixZero = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0;
    if (prefixZero && h[5] === 0 && h[6] === 0 && h[7] === 0) {
      return { kind: 'unspecified-v6', blocked: true, reason: `Blocked unspecified IPv6 (${ip})` };
    }
    if (prefixZero && h[5] === 0 && h[6] === 0 && h[7] === 1) {
      return { kind: 'loopback', blocked: false, loopback: true };
    }
    // IPv4-mapped (::ffff:0:0/96)
    if (prefixZero && h[5] === 0xffff) {
      const embedded = classifyIpAddress(hextetsToIpv4(h[6], h[7]));
      if (embedded.blocked || embedded.loopback) {
        return { kind: 'ipv4-mapped-blocked', blocked: true, reason: `Blocked IPv4-mapped IPv6 (${ip})` };
      }
      return { kind: 'ipv4-mapped-v6', blocked: false };
    }
    // IPv4-translated (::ffff:0:0:0/96)
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0) {
      const embedded = classifyIpAddress(hextetsToIpv4(h[6], h[7]));
      if (embedded.blocked || embedded.loopback) {
        return { kind: 'ipv4-translated-blocked', blocked: true, reason: `Blocked IPv4-translated IPv6 (${ip})` };
      }
      return { kind: 'ipv4-translated-v6', blocked: false };
    }
    // Deprecated IPv4-compatible (::/96)
    if (prefixZero && h[5] === 0) {
      const embedded = classifyIpAddress(hextetsToIpv4(h[6], h[7]));
      if (embedded.blocked || embedded.loopback) {
        return { kind: 'ipv4-compat-blocked', blocked: true, reason: `Blocked IPv4-compatible IPv6 (${ip})` };
      }
      return { kind: 'ipv4-compat-v6', blocked: false };
    }
    // NAT64 well-known (64:ff9b::/96)
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
      const embedded = classifyIpAddress(hextetsToIpv4(h[6], h[7]));
      if (embedded.blocked || embedded.loopback) {
        return { kind: 'nat64-blocked', blocked: true, reason: `Blocked NAT64 IPv6 (${ip})` };
      }
      return { kind: 'nat64-v6', blocked: false };
    }
    // NAT64 local-use (64:ff9b:1::/48, RFC 8215), 6to4 (2002::/16), Teredo (2001:0000::/32):
    // Block transition/tunneling prefixes outright so embedded IPv4 metadata/loopback cannot bypass SSRF.
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) {
      return { kind: 'nat64-local-blocked', blocked: true, reason: `Blocked NAT64 local-use IPv6 (${ip})` };
    }
    if (h[0] === 0x2002) {
      return { kind: '6to4-blocked', blocked: true, reason: `Blocked 6to4 transition IPv6 (${ip})` };
    }
    if (h[0] === 0x2001 && h[1] === 0x0000) {
      return { kind: 'teredo-blocked', blocked: true, reason: `Blocked Teredo transition IPv6 (${ip})` };
    }
    // AWS IPv6 IMDS (fd00:ec2::254)
    if (h[0] === 0xfd00 && h[1] === 0x0ec2 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0 && h[6] === 0 && h[7] === 0x0254) {
      return { kind: 'metadata-v6', blocked: true, reason: `Blocked IPv6 cloud metadata (${ip})` };
    }
    // Link-local (fe80::/10)
    if ((h[0] & 0xffc0) === 0xfe80) {
      return { kind: 'link-local-v6', blocked: true, reason: `Blocked IPv6 link-local (${ip})` };
    }
    // Multicast (ff00::/8)
    if ((h[0] & 0xff00) === 0xff00) {
      return { kind: 'multicast-v6', blocked: true, reason: `Blocked IPv6 multicast (${ip})` };
    }
    return { kind: 'public-ipv6', blocked: false };
  }

  return { kind: 'hostname', blocked: false };
}

function isLoopbackHost(hostname) {
  const h = normalizeHostname(hostname);
  if (!h) return false;
  if (LOOPBACK_HOSTS.has(h) || h.endsWith('.localhost')) return true;
  if (net.isIPv4(h)) {
    const octets = parseIpv4Octets(h);
    return Boolean(octets && octets[0] === 127);
  }
  if (net.isIPv6(h)) {
    const hextets = parseIpv6Hextets(h);
    return Boolean(
      hextets &&
        hextets[0] === 0 &&
        hextets[1] === 0 &&
        hextets[2] === 0 &&
        hextets[3] === 0 &&
        hextets[4] === 0 &&
        hextets[5] === 0 &&
        hextets[6] === 0 &&
        hextets[7] === 1
    );
  }
  return false;
}

async function verifyDnsRebindingGuard(hostname, options = {}) {
  const h = normalizeHostname(hostname);
  if (!h) {
    throw makeSafeError('WEB_SCAN_SSRF_BLOCKED', 'Empty hostname rejected by DNS guard');
  }
  if (net.isIP(h) !== 0 || h === 'localhost' || h.endsWith('.localhost')) {
    return { skipped: true, addresses: [h] };
  }

  const lookupFn =
    typeof options.lookupFn === 'function'
      ? options.lookupFn
      : (name, opts) => dns.promises.lookup(name, opts);

  const normalizeAddrs = (records) => {
    const list = Array.isArray(records) ? records : records ? [records] : [];
    const addrs = list
      .map((r) => normalizeHostname(typeof r === 'string' ? r : r && r.address))
      .filter(Boolean);
    return [...new Set(addrs)].sort();
  };

  let first;
  let second;
  try {
    first = normalizeAddrs(await lookupFn(h, { all: true, verbatim: true }));
    second = normalizeAddrs(await lookupFn(h, { all: true, verbatim: true }));
  } catch (err) {
    throw makeSafeError(
      'WEB_SCAN_DNS_FAILED',
      `DNS resolution failed for target host (${scrubString((err && err.message) || 'lookup error', 100)})`
    );
  }

  if (first.length === 0 || second.length === 0) {
    throw makeSafeError('WEB_SCAN_SSRF_BLOCKED', 'Target hostname returned no DNS A/AAAA records');
  }
  if (first.length !== second.length || first.some((ip, i) => ip !== second[i])) {
    throw makeSafeError(
      'WEB_SCAN_SSRF_BLOCKED',
      'DNS rebinding suspected: resolved IP set shifted between consecutive lookups'
    );
  }

  const allowLoopback = isLoopbackHost(h);
  for (const ip of first) {
    const cls = classifyIpAddress(ip);
    if (cls.blocked) {
      throw makeSafeError('WEB_SCAN_SSRF_BLOCKED', `DNS resolved target to blocked address: ${cls.reason}`);
    }
    if (cls.loopback && !allowLoopback) {
      throw makeSafeError('WEB_SCAN_SSRF_BLOCKED', 'DNS resolved non-loopback target to loopback address');
    }
  }

  return { skipped: false, addresses: first };
}

function isBlockedMetadataHost(hostname) {
  const h = normalizeHostname(hostname);
  if (!h) return true;
  if (BLOCKED_METADATA_HOSTNAMES.has(h)) return true;
  for (const suffix of BLOCKED_METADATA_SUFFIXES) {
    if (h.endsWith(suffix)) return true;
  }
  return false;
}

function loadScopeAllowlist(scopeFilePath) {
  if (typeof scopeFilePath !== 'string' || !scopeFilePath.trim()) {
    throw makeSafeError('WEB_SCAN_INVALID_SCOPE', 'Scope file path must be a non-empty string');
  }
  const resolved = path.resolve(scopeFilePath);
  const raw = readRegularFileSafe(resolved, {
    maxBytes: MAX_SCOPE_FILE_BYTES,
    encoding: 'utf8',
    label: 'web-scanner scope file',
  });

  const allowedHosts = new Set();
  const allowedOrigins = new Set();

  const trimmed = raw.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let obj;
    try {
      obj = JSON.parse(raw);
    } catch (err) {
      throw makeSafeError('WEB_SCAN_INVALID_SCOPE', `Invalid JSON in scope file: ${err.message}`);
    }
    if (!isPlainObject(obj)) {
      throw makeSafeError('WEB_SCAN_INVALID_SCOPE', 'JSON scope file must be a plain object');
    }
    const hostList = Array.isArray(obj.allowedHosts) ? obj.allowedHosts : [];
    const originList = Array.isArray(obj.allowedOrigins) ? obj.allowedOrigins : [];
    for (const h of hostList) {
      if (typeof h !== 'string' || !h.trim()) continue;
      if (h.includes('*')) {
        throw makeSafeError('WEB_SCAN_INVALID_SCOPE', 'Wildcard host entries are prohibited in scope file');
      }
      allowedHosts.add(normalizeHostname(h));
    }
    for (const o of originList) {
      if (typeof o !== 'string' || !o.trim()) continue;
      if (o.includes('*')) {
        throw makeSafeError('WEB_SCAN_INVALID_SCOPE', 'Wildcard origin entries are prohibited in scope file');
      }
      try {
        const u = new URL(o.trim());
        if (u.protocol === 'http:' || u.protocol === 'https:') {
          // Scope origins strictly by exact scheme + host + port (never widen to allowedHosts).
          allowedOrigins.add(u.origin.toLowerCase());
        }
      } catch {
        // ignore malformed entry; fail closed if no match
      }
    }
  } else {
    // Plain newline-delimited allowlist of hostnames or http(s) origins (comments starting with # ignored)
    for (const line of raw.split(/\r?\n/)) {
      const entry = line.trim();
      if (!entry || entry.startsWith('#')) continue;
      if (entry.includes('*')) {
        throw makeSafeError('WEB_SCAN_INVALID_SCOPE', 'Wildcard entries are prohibited in scope file');
      }
      if (/^https?:\/\//i.test(entry)) {
        try {
          const u = new URL(entry);
          allowedOrigins.add(u.origin.toLowerCase());
        } catch {
          // skip invalid line
        }
      } else {
        allowedHosts.add(normalizeHostname(entry));
      }
    }
  }

  return { scopePath: resolved, allowedHosts, allowedOrigins };
}

function validateTargetUrl(rawUrl, options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const env = opts.env || process.env;

  // 1. Enclave / regulated compartment gate ALWAYS wins (fail closed before URL/network work).
  const enclaveState = resolveEnclaveState({
    enclave: opts.enclave,
    env,
    root: opts.root || process.cwd(),
    ledger: opts.ledger,
    compartment: opts.compartment,
  });
  if (enclaveState.enclave) {
    throw makeSafeError(
      'WEB_SCAN_ENCLAVE_BLOCKED',
      `Live web scanning is hard-blocked in enclave/regulated mode (${enclaveState.reasons.join(', ')})`
    );
  }

  // 2. Parse URL and enforce http:/https: scheme only.
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw makeSafeError('WEB_SCAN_INVALID_URL', 'Target URL must be a non-empty http:// or https:// URL');
  }
  const trimmed = rawUrl.trim();
  if (/[\x00-\x1f\x7f\s]/.test(trimmed)) {
    throw makeSafeError('WEB_SCAN_INVALID_URL', 'Target URL must not contain whitespace or control characters');
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw makeSafeError('WEB_SCAN_INVALID_URL', `Invalid target URL: ${scrubString(trimmed, 80)}`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw makeSafeError(
      'WEB_SCAN_SCHEME_BLOCKED',
      `Blocked URL scheme "${parsed.protocol}"; only http: and https: are permitted`
    );
  }
  if (parsed.username || parsed.password) {
    throw makeSafeError('WEB_SCAN_CREDENTIALS_BLOCKED', 'Target URL must not contain embedded credentials');
  }

  // 3. SSRF & Cloud Metadata hard-block (cannot be overridden by --authorized or --scope-file).
  const hostname = normalizeHostname(parsed.hostname);
  if (!hostname || hostname.includes('*')) {
    throw makeSafeError('WEB_SCAN_SSRF_BLOCKED', 'Invalid or wildcard target hostname rejected');
  }
  if (isBlockedMetadataHost(hostname)) {
    throw makeSafeError(
      'WEB_SCAN_SSRF_BLOCKED',
      `Blocked cloud metadata target hostname: ${hostname}`
    );
  }
  const ipClass = classifyIpAddress(hostname);
  if (ipClass.blocked) {
    throw makeSafeError('WEB_SCAN_SSRF_BLOCKED', ipClass.reason);
  }

  // 4. Target Authorization Gate (mirroring TinFoil dast-gate.js):
  //    Loopback is permitted by default; non-loopback requires explicit --authorized or matching --scope-file.
  const loopback = isLoopbackHost(hostname);
  let authSource = loopback ? 'loopback-default' : null;

  if (!loopback) {
    if (opts.authorized === true) {
      authSource = 'cli-flag:--authorized';
    } else if (opts.scopeFile) {
      const scope = loadScopeAllowlist(opts.scopeFile);
      const originLower = parsed.origin.toLowerCase();
      if (scope.allowedOrigins.has(originLower) || scope.allowedHosts.has(hostname)) {
        authSource = `scope-file:${path.basename(scope.scopePath)}`;
      }
    }
    if (!authSource) {
      throw makeSafeError(
        'WEB_SCAN_UNAUTHORIZED',
        `Non-loopback target "${hostname}" requires explicit --authorized or a matching --scope-file allowlist`
      );
    }
  }

  return {
    url: parsed.toString(),
    displayUrl: sanitizeDisplayUrl(parsed.toString()),
    origin: parsed.origin,
    protocol: parsed.protocol,
    hostname,
    port: parsed.port || (parsed.protocol === 'https:' ? '443' : '80'),
    loopback,
    authSource,
    enclaveState,
  };
}

function sanitizeDisplayUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ''));
    const safePath = sanitizeWebSnippet(u.pathname || '/', 160).replace(/\s+/g, '');
    return `${u.origin}${safePath.startsWith('/') ? safePath : '/' + safePath}`;
  } catch {
    return sanitizeWebSnippet(String(rawUrl || ''), 160);
  }
}

// ---------------------------------------------------------------------------
// 2. Untrusted Web Content Fencing & Safe Parsing Helpers
// ---------------------------------------------------------------------------

function fenceWebText(rawText, maxBytes = 2048) {
  return fenceExternalPayload(String(rawText || ''), {
    source: WEB_FENCE_SOURCE,
    maxBytes: Math.min(Math.max(256, maxBytes), MAX_OUTPUT_BYTES),
  });
}

function sanitizeWebSnippet(rawText, maxLen = 180) {
  return sanitizeUntrustedText(String(rawText || ''), maxLen);
}

function stripHtmlToPlainText(html) {
  if (typeof html !== 'string' || !html) return '';
  return html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, '\'')
    .replace(/\s+/g, ' ')
    .trim();
}

function parseSetCookieHeaders(rawCookies, nowMs = Date.now()) {
  const list = Array.isArray(rawCookies) ? rawCookies : rawCookies ? [rawCookies] : [];
  const parsed = [];

  for (const raw of list) {
    if (typeof raw !== 'string' || !raw.trim()) continue;
    const parts = raw.split(';').map((p) => p.trim()).filter(Boolean);
    if (parts.length === 0) continue;
    const eqIdx = parts[0].indexOf('=');
    if (eqIdx <= 0) continue;

    const name = sanitizeWebSnippet(parts[0].slice(0, eqIdx).trim(), 80);
    if (!name) continue;

    let httpOnly = false;
    let secure = false;
    let sameSite = null;
    let maxAgeSeconds = null;
    let expiresAt = null;
    let domain = null;
    let cookiePath = '/';

    for (let i = 1; i < parts.length; i += 1) {
      const attr = parts[i];
      const aEq = attr.indexOf('=');
      const k = (aEq === -1 ? attr : attr.slice(0, aEq)).trim().toLowerCase();
      const v = aEq === -1 ? '' : attr.slice(aEq + 1).trim();
      if (k === 'httponly') httpOnly = true;
      else if (k === 'secure') secure = true;
      else if (k === 'samesite') {
        const lower = v.toLowerCase();
        sameSite = hasOwn(VALID_SAMESITE_MAP, lower) ? VALID_SAMESITE_MAP[lower] : (v ? 'Invalid' : '');
      } else if (k === 'max-age') {
        const n = Number(v);
        if (Number.isFinite(n)) maxAgeSeconds = n;
      } else if (k === 'expires') {
        const ts = Date.parse(v);
        if (Number.isFinite(ts)) expiresAt = ts;
      } else if (k === 'domain') {
        domain = sanitizeWebSnippet(normalizeHostname(v.replace(/^\./, '')), 120) || null;
      } else if (k === 'path' && v) {
        cookiePath = sanitizeWebSnippet(v, 80);
      }
    }

    let lifetimeDays = null;
    if (maxAgeSeconds !== null) {
      lifetimeDays = Math.max(0, Math.round((maxAgeSeconds / 86400) * 10) / 10);
    } else if (expiresAt !== null) {
      lifetimeDays = Math.max(0, Math.round(((expiresAt - nowMs) / 86400000) * 10) / 10);
    }

    parsed.push({
      name,
      httpOnly,
      secure,
      sameSite,
      lifetimeDays,
      domain,
      path: cookiePath,
      source: 'set-cookie',
    });
  }

  return parsed;
}

function extractDynamicScriptUrls(scriptText, targetOrigin) {
  if (typeof scriptText !== 'string' || !scriptText.trim()) return [];
  const stripped = stripCommentsPreserveLines(scriptText, '.js');
  const urls = [];
  const seen = new Set();

  const addUrl = (raw) => {
    if (!raw || urls.length >= MAX_CAPTURED_REQUEST_URLS) return;
    const cleaned = String(raw).trim().replace(/[)'"`\\,;]+$/, '');
    if (!cleaned || cleaned.startsWith('data:')) return;
    try {
      const resolved = new URL(cleaned, targetOrigin);
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return;
      const href = resolved.toString();
      if (!seen.has(href)) {
        seen.add(href);
        urls.push(href);
      }
    } catch {
      // ignore unparseable URL fragments
    }
  };

  // Absolute http(s) URLs in script literals (dynamic script injection, fetch, sendBeacon, XHR, Image)
  const absRe = /https?:\/\/[^\s"'`<>()\\;,]+/gi;
  let m;
  while ((m = absRe.exec(stripped)) !== null) {
    addUrl(m[0]);
  }

  // Protocol-relative quoted URLs (e.g. "//cdn.segment.com/analytics.js/v1/...")
  const protoRelRe = /(['"`])(\/\/[a-z0-9.-]+\.[a-z]{2,}(?:\/[^\s"'`<>()\\;,]*)?)\1/gi;
  while ((m = protoRelRe.exec(stripped)) !== null) {
    addUrl(m[2]);
  }

  return urls;
}

function extractHtmlSignals(html, targetOrigin) {
  const scriptSrcs = [];
  const resourceUrls = [];
  const inlineScripts = [];
  const links = [];

  if (typeof html !== 'string' || !html) {
    return { scriptSrcs, resourceUrls, inlineScripts, links };
  }

  // Extract <script ... src="..."> and inline script contents
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = scriptRe.exec(html)) !== null) {
    const attrs = m[1] || '';
    const body = m[2] || '';
    const srcMatch = attrs.match(/\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))/i);
    if (srcMatch) {
      const rawSrc = (srcMatch[1] || srcMatch[2] || srcMatch[3] || '').trim();
      if (rawSrc) {
        try {
          const resolved = new URL(rawSrc, targetOrigin).toString();
          scriptSrcs.push(resolved);
          resourceUrls.push(resolved);
        } catch {
          // ignore unparseable src
        }
      }
    }
    if (body && body.trim()) {
      const boundedBody = body.slice(0, 8192);
      inlineScripts.push(boundedBody);
      for (const dynUrl of extractDynamicScriptUrls(boundedBody, targetOrigin)) {
        resourceUrls.push(dynUrl);
      }
    }
  }

  // Extract tracking pixels / iframes / beacons (<img src=...>, <iframe src=...>)
  const mediaRe = /<(?:img|iframe)\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))/gi;
  while ((m = mediaRe.exec(html)) !== null) {
    const rawSrc = (m[1] || m[2] || m[3] || '').trim();
    if (!rawSrc || rawSrc.startsWith('data:')) continue;
    try {
      resourceUrls.push(new URL(rawSrc, targetOrigin).toString());
    } catch {
      // ignore unparseable URL
    }
  }

  // Extract <a href="...">text</a> links for policy surface discovery
  const linkRe = /<a\b([^>]*)>([\s\S]*?)<\/a>/gi;
  while ((m = linkRe.exec(html)) !== null) {
    const attrs = m[1] || '';
    const hrefMatch = attrs.match(/\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))/i);
    if (!hrefMatch) continue;
    const rawHref = (hrefMatch[1] || hrefMatch[2] || hrefMatch[3] || '').trim();
    if (!rawHref || rawHref.startsWith('#') || /^javascript:/i.test(rawHref) || /^mailto:/i.test(rawHref)) continue;
    const text = stripHtmlToPlainText(m[2] || '');
    try {
      const resolved = new URL(rawHref, targetOrigin).toString();
      links.push({
        href: resolved,
        rawHref,
        text: sanitizeWebSnippet(text, 120),
      });
    } catch {
      // ignore invalid href
    }
  }

  return { scriptSrcs, resourceUrls, inlineScripts, links };
}

function getSetCookieArrayFromHeaders(headers) {
  if (!headers) return [];
  if (typeof headers.getSetCookie === 'function') {
    try {
      const arr = headers.getSetCookie();
      if (Array.isArray(arr) && arr.length > 0) return arr;
    } catch {
      // fallback below
    }
  }
  if (typeof headers.get === 'function') {
    const single = headers.get('set-cookie');
    if (single) return [single];
  }
  if (isPlainObject(headers)) {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === 'set-cookie') {
        return Array.isArray(v) ? v : v ? [String(v)] : [];
      }
    }
  }
  return [];
}

function normalizeHeadersMap(headers) {
  const map = {};
  if (!headers) return map;
  if (typeof headers.forEach === 'function') {
    headers.forEach((value, key) => {
      const k = String(key || '').toLowerCase();
      if (k && k !== 'set-cookie') {
        map[k] = sanitizeWebSnippet(String(value || ''), 512);
      }
    });
  } else if (isPlainObject(headers)) {
    for (const [key, value] of Object.entries(headers)) {
      const k = String(key || '').toLowerCase();
      if (k && k !== 'set-cookie') {
        map[k] = sanitizeWebSnippet(Array.isArray(value) ? value.join(', ') : String(value || ''), 512);
      }
    }
  }
  return map;
}

// ---------------------------------------------------------------------------
// 3. Bounded HTTP Fetcher & Pluggable Collectors (Chromium + HTTP Fallback)
// ---------------------------------------------------------------------------

function normalizeTimeoutMs(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_TIMEOUT_MS;
  return Math.min(Math.max(Math.floor(n), MIN_TIMEOUT_MS), MAX_TIMEOUT_MS);
}

function raceWithSignal(promise, signal, onAbort) {
  if (!signal) return promise;
  if (signal.aborted) {
    if (typeof onAbort === 'function') {
      try { onAbort(); } catch { /* ignore */ }
    }
    return Promise.reject(signal.reason || makeSafeError('WEB_SCAN_TIMEOUT', 'Request timed out'));
  }
  return new Promise((resolve, reject) => {
    const onAbortEvent = () => {
      if (typeof onAbort === 'function') {
        try { onAbort(); } catch { /* ignore */ }
      }
      reject(signal.reason || makeSafeError('WEB_SCAN_TIMEOUT', 'Request timed out'));
    };
    signal.addEventListener('abort', onAbortEvent, { once: true });
    Promise.resolve(promise).then(
      (val) => {
        signal.removeEventListener('abort', onAbortEvent);
        resolve(val);
      },
      (err) => {
        signal.removeEventListener('abort', onAbortEvent);
        reject(err);
      }
    );
  });
}

async function readBoundedBody(response, maxBytes, signal = null) {
  if (response && response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    const cancelReader = () => {
      try {
        const p = reader.cancel();
        if (p && typeof p.catch === 'function') p.catch(() => {});
      } catch { /* ignore */ }
    };
    try {
      while (true) {
        const { done, value } = await raceWithSignal(reader.read(), signal, cancelReader);
        if (done) break;
        const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
        total += buf.length;
        if (total > maxBytes) {
          cancelReader();
          const allowed = buf.subarray(0, Math.max(0, buf.length - (total - maxBytes)));
          if (allowed.length > 0) chunks.push(allowed);
          return { text: Buffer.concat(chunks).toString('utf8'), truncated: true };
        }
        chunks.push(buf);
      }
    } finally {
      try { reader.releaseLock(); } catch { /* ignore */ }
    }
    return { text: Buffer.concat(chunks, total).toString('utf8'), truncated: false };
  }

  if (response && typeof response.text === 'function') {
    const raw = String(await raceWithSignal(response.text(), signal));
    if (Buffer.byteLength(raw, 'utf8') > maxBytes) {
      return { text: Buffer.from(raw, 'utf8').subarray(0, maxBytes).toString('utf8'), truncated: true };
    }
    return { text: raw, truncated: false };
  }

  return { text: '', truncated: false };
}

async function safeBoundedFetch(rawUrl, init = {}, options = {}) {
  // Always re-validate every URL against enclave + SSRF/metadata + authorization rules.
  const validated = validateTargetUrl(rawUrl, options.validationOpts);
  // Enforce DNS resolution & rebinding guard whenever using live DNS or an injected lookupFn.
  if (typeof options.lookupFn === 'function' || typeof options.fetchFn !== 'function') {
    await verifyDnsRebindingGuard(validated.hostname, { lookupFn: options.lookupFn });
  }
  const fetchFn = typeof options.fetchFn === 'function' ? options.fetchFn : globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    throw makeSafeError('WEB_SCAN_FETCH_UNAVAILABLE', 'Node fetch implementation is unavailable');
  }

  const timeoutMs = normalizeTimeoutMs(options.timeoutMs);
  const maxBytes = Math.max(1024, Number(options.maxBytes) || MAX_HTML_BYTES);
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(makeSafeError('WEB_SCAN_TIMEOUT', `Request timed out after ${timeoutMs}ms`));
  }, timeoutMs);
  if (typeof timer.unref === 'function') timer.unref();

  try {
    const response = await raceWithSignal(
      fetchFn(validated.url, {
        method: 'GET',
        ...init,
        redirect: 'manual',
        signal: controller.signal,
      }),
      controller.signal
    );
    if (!response || typeof response !== 'object') {
      throw makeSafeError('WEB_SCAN_BAD_RESPONSE', 'Target returned empty response');
    }
    const status = Number(response.status) || 0;
    const headers = normalizeHeadersMap(response.headers);
    const setCookies = getSetCookieArrayFromHeaders(response.headers);
    const { text, truncated } = await readBoundedBody(response, maxBytes, controller.signal);
    return {
      ok: status >= 200 && status < 300,
      status,
      url: validated.displayUrl,
      headers,
      setCookies,
      bodyText: text,
      truncated,
    };
  } finally {
    clearTimeout(timer);
  }
}

function discoverPolicyCandidates(links, targetOrigin, rulesBlob) {
  const surfaces = rulesBlob.policySurfaces;
  const discovered = {
    privacyPolicy: [],
    cookiePolicy: [],
    termsOfService: [],
    doNotSellOrShare: [],
    dsarAndDeletion: [],
  };

  const matchSurface = (link, spec) => {
    const hrefLower = String(link.rawHref || link.href || '').toLowerCase();
    const textLower = String(link.text || '').toLowerCase();
    for (const pat of spec.hrefPatterns || []) {
      if (new RegExp(pat, 'i').test(hrefLower)) return true;
    }
    for (const pat of spec.linkTextPatterns || []) {
      if (textLower.includes(pat.toLowerCase())) return true;
    }
    return false;
  };

  for (const link of links || []) {
    for (const key of Object.keys(discovered)) {
      if (matchSurface(link, surfaces[key])) {
        if (!discovered[key].some((x) => x.href === link.href)) {
          discovered[key].push({ href: link.href, text: link.text });
        }
      }
    }
  }

  return discovered;
}

function buildChromiumChildEnv(sourceEnv = process.env) {
  const scrubbed = scrubChildEnv(sourceEnv || {});
  const env = {};
  for (const key of CHROMIUM_ENV_ALLOWLIST) {
    if (hasOwn(scrubbed, key) && typeof scrubbed[key] === 'string' && scrubbed[key].length > 0) {
      env[key] = scrubbed[key];
    }
  }
  return env;
}

function buildChromiumLaunchConfig(options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const minimalEnv = buildChromiumChildEnv(opts.env || process.env);
  const safeExtraArgs = Array.isArray(opts.extraArgs)
    ? opts.extraArgs.filter(
        (a) =>
          typeof a === 'string' &&
          !a.includes('\0') &&
          CHROMIUM_BENIGN_EXTRA_ARG_PATTERNS.some((re) => re.test(a))
      )
    : [];

  // Place benign extra args FIRST and CHROMIUM_REQUIRED_ARGS LAST so Chromium's
  // last-flag-wins parsing can never override security/keychain flags.
  const args = [...new Set([...safeExtraArgs, ...CHROMIUM_REQUIRED_ARGS])];

  return {
    headless: true,
    shell: false,
    env: minimalEnv,
    args,
    incognito: true,
    timeout: normalizeTimeoutMs(opts.timeoutMs),
  };
}

function tryResolvePlaywright(env = process.env, options = {}) {
  for (const modName of ['playwright-core', 'playwright']) {
    try {
      return require(modName);
    } catch {
      // Optional dependency; try global npm install resolution next.
    }
  }

  // Resolve Playwright installed via `npm install -g playwright` (scripts/install-tools.js --category web)
  // without spawning a subprocess or relying on scrubbed NODE_PATH.
  try {
    const pwBin = findExecutable('playwright', env, { includeDefaultDirs: options.includeDefaultDirs });
    if (pwBin) {
      const realBin = fs.realpathSync(pwBin);
      const binDir = path.dirname(realBin);
      const candidateNodeModulesDirs = [
        path.resolve(binDir, '..'),
        path.resolve(binDir, '..', '..'),
        path.resolve(binDir, '..', 'lib', 'node_modules'),
        path.resolve(binDir, '..', 'node_modules'),
      ];
      for (const baseDir of [...new Set(candidateNodeModulesDirs)]) {
        for (const modName of ['playwright-core', 'playwright']) {
          const pkgDir = path.basename(baseDir) === modName ? baseDir : path.join(baseDir, modName);
          const pkgJson = path.join(pkgDir, 'package.json');
          if (!fs.existsSync(pkgJson)) continue;
          const realPkgDir = fs.realpathSync(pkgDir);
          assertNoSymlinkAncestors(realPkgDir, 'playwright module dir');
          const scopedReq = createRequire(path.join(realPkgDir, 'package.json'));
          const loaded = scopedReq(realPkgDir);
          if (loaded && loaded.chromium && typeof loaded.chromium.launch === 'function') {
            return loaded;
          }
        }
      }
    }
  } catch {
    // Fall back cleanly to zero-dependency HTTP/HTML collector.
  }
  return null;
}

async function collectWithChromium(targetInfo, rulesBlob, options = {}) {
  const pw = options.playwrightModule || tryResolvePlaywright(options.env);
  if (!pw || !pw.chromium || typeof pw.chromium.launch !== 'function') {
    throw makeSafeError('WEB_SCAN_CHROMIUM_UNAVAILABLE', 'Playwright/Chromium is not installed');
  }

  // Enforce DNS rebinding guard and pre-flight redirect check (Playwright page.route does NOT
  // intercept HTTP 3xx server redirects, so reject 3xx before launching/navigating Chromium).
  if (typeof options.lookupFn === 'function' || typeof options.fetchFn !== 'function') {
    await verifyDnsRebindingGuard(targetInfo.hostname, { lookupFn: options.lookupFn });
  }
  const preflight = await safeBoundedFetch(
    targetInfo.url,
    { headers: { Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.1' } },
    {
      fetchFn: options.fetchFn,
      lookupFn: options.lookupFn,
      timeoutMs: options.timeoutMs,
      maxBytes: 4096,
      validationOpts: options.validationOpts,
    }
  );
  if (preflight.status >= 300 && preflight.status < 400) {
    throw makeSafeError(
      'WEB_SCAN_REDIRECT_BLOCKED',
      `HTTP ${preflight.status} redirect rejected before Chromium navigation`
    );
  }

  const launchConfig = buildChromiumLaunchConfig({
    env: options.env,
    timeoutMs: options.timeoutMs,
  });

  const browser = await pw.chromium.launch({
    headless: launchConfig.headless,
    args: launchConfig.args,
    env: launchConfig.env,
    timeout: launchConfig.timeout,
  });

  const runBrowserPass = async (extraHeaders = {}) => {
    const context = await browser.newContext({
      ignoreHTTPSErrors: false,
      serviceWorkers: 'block',
      acceptDownloads: false,
      permissions: [],
      extraHTTPHeaders: extraHeaders,
    });
    try {
      const page = await context.newPage();
      const requestUrls = [];
      const responseHeaders = {};

      const routeHandler = async (route) => {
        const reqUrl = route.request().url();
        try {
          const parsed = new URL(reqUrl);
          if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            return route.abort();
          }
          if (parsed.username || parsed.password) {
            return route.abort();
          }
          const host = normalizeHostname(parsed.hostname);
          if (isBlockedMetadataHost(host) || classifyIpAddress(host).blocked) {
            return route.abort();
          }
          if (requestUrls.length < MAX_CAPTURED_REQUEST_URLS) {
            requestUrls.push(reqUrl);
          }
          // Only actually perform network requests to the authorized target origin; abort external
          // third-party trackers AFTER recording them so passive scanning never leaks beacons!
          if (parsed.origin !== targetInfo.origin) {
            return route.abort();
          }
          // Defense-in-depth against UA-conditional / TOCTOU server-side 3xx redirects during navigation:
          // fetch with maxRedirects: 0 and abort any 3xx hop before Chromium can follow it.
          const isNav = typeof route.request().isNavigationRequest === 'function' && route.request().isNavigationRequest();
          if (isNav && typeof route.fetch === 'function' && typeof route.fulfill === 'function') {
            const navResp = await route.fetch({ maxRedirects: 0 });
            const navStatus = typeof navResp.status === 'function' ? navResp.status() : 0;
            if (navStatus >= 300 && navStatus < 400) {
              return route.abort();
            }
            return route.fulfill({ response: navResp });
          }
        } catch {
          return route.abort();
        }
        return route.continue();
      };

      if (typeof context.route === 'function') {
        await context.route('**/*', routeHandler);
      } else if (typeof page.route === 'function') {
        await page.route('**/*', routeHandler);
      }

      const resp = await page.goto(targetInfo.url, {
        waitUntil: 'domcontentloaded',
        timeout: launchConfig.timeout,
      });
      const status = resp ? resp.status() : 0;
      if (resp && typeof resp.url === 'function') {
        const finalUrl = resp.url();
        if (typeof finalUrl === 'string' && finalUrl.trim()) {
          let parsedFinal;
          try {
            parsedFinal = new URL(finalUrl);
          } catch {
            throw makeSafeError('WEB_SCAN_REDIRECT_BLOCKED', 'Chromium landed on invalid URL');
          }
          if (parsedFinal.origin !== targetInfo.origin) {
            throw makeSafeError('WEB_SCAN_REDIRECT_BLOCKED', 'Chromium redirected off authorized target origin');
          }
        }
      }
      if (resp) {
        const h = await resp.allHeaders();
        Object.assign(responseHeaders, normalizeHeadersMap(h));
      }
      const html = (await page.content()).slice(0, MAX_HTML_BYTES);
      const browserCookies = (await context.cookies()).map((c) => {
        const rawSs = String(c.sameSite || '').trim().toLowerCase();
        const safeSameSite = hasOwn(VALID_SAMESITE_MAP, rawSs) ? VALID_SAMESITE_MAP[rawSs] : (rawSs ? 'Invalid' : null);
        return {
          name: sanitizeWebSnippet(c.name, 80),
          httpOnly: Boolean(c.httpOnly),
          secure: Boolean(c.secure),
          sameSite: safeSameSite,
          lifetimeDays:
            typeof c.expires === 'number' && c.expires > 0
              ? Math.max(0, Math.round(((c.expires * 1000 - Date.now()) / 86400000) * 10) / 10)
              : null,
          domain: sanitizeWebSnippet(normalizeHostname(c.domain || ''), 120) || null,
          path: sanitizeWebSnippet(c.path || '/', 80),
          source: 'browser-cookie',
        };
      });
      const storageKeys = await page.evaluate(() => {
        const keys = [];
        try {
          for (let i = 0; i < window.localStorage.length; i += 1) {
            keys.push(`localStorage:${window.localStorage.key(i)}`);
          }
        } catch { /* ignore */ }
        try {
          for (let i = 0; i < window.sessionStorage.length; i += 1) {
            keys.push(`sessionStorage:${window.sessionStorage.key(i)}`);
          }
        } catch { /* ignore */ }
        return keys.slice(0, 100);
      });

      const htmlSignals = extractHtmlSignals(html, targetInfo.origin);
      return {
        status,
        headers: responseHeaders,
        cookies: browserCookies,
        storageKeys: storageKeys.map((k) => sanitizeWebSnippet(k, 80)),
        requestUrls: [...new Set([...requestUrls, ...htmlSignals.resourceUrls])],
        scriptSrcs: htmlSignals.scriptSrcs,
        inlineScripts: htmlSignals.inlineScripts,
        links: htmlSignals.links,
        pageText: stripHtmlToPlainText(html),
      };
    } finally {
      await context.close();
    }
  };

  try {
    const pass1 = await runBrowserPass({});
    const pass2 = await runBrowserPass({ 'Sec-GPC': '1', DNT: '1' });

    // Fetch /.well-known/gpc.json and policy pages via bounded HTTP fetcher (same-origin + SSRF-checked).
    const gpcWellKnown = await fetchGpcWellKnown(targetInfo, options);
    const policyFetch = await fetchDiscoveredPolicies(targetInfo, pass1.links, rulesBlob, options);

    return {
      collector: 'chromium',
      chromiumLaunchConfig: {
        headless: launchConfig.headless,
        shell: launchConfig.shell,
        args: launchConfig.args,
        incognito: launchConfig.incognito,
      },
      pass1,
      pass2: { ...pass2, wellKnownGpc: gpcWellKnown },
      pass3: policyFetch,
    };
  } finally {
    await browser.close();
  }
}

async function fetchGpcWellKnown(targetInfo, options) {
  const gpcUrl = new URL('/.well-known/gpc.json', targetInfo.origin).toString();
  try {
    const res = await safeBoundedFetch(
      gpcUrl,
      { headers: { Accept: 'application/json', 'Sec-GPC': '1' } },
      {
        fetchFn: options.fetchFn,
        lookupFn: options.lookupFn,
        timeoutMs: options.timeoutMs,
        maxBytes: MAX_GPC_JSON_BYTES,
        validationOpts: options.validationOpts,
      }
    );
    if (!res.ok) {
      return { present: false, status: res.status, valid: false, gpc: false, lastUpdate: null };
    }
    let parsed = null;
    try {
      parsed = JSON.parse(res.bodyText);
    } catch {
      return { present: true, status: res.status, valid: false, gpc: false, lastUpdate: null };
    }
    const gpcFlag = Boolean(isPlainObject(parsed) && parsed.gpc === true);
    const lastUpdate = isPlainObject(parsed) && typeof parsed.lastUpdate === 'string'
      ? sanitizeWebSnippet(parsed.lastUpdate, 40)
      : null;
    return {
      present: true,
      status: res.status,
      valid: gpcFlag,
      gpc: gpcFlag,
      lastUpdate,
    };
  } catch {
    return { present: false, status: 0, valid: false, gpc: false, lastUpdate: null };
  }
}

async function fetchDiscoveredPolicies(targetInfo, links, rulesBlob, options) {
  const discovered = discoverPolicyCandidates(links, targetInfo.origin, rulesBlob);
  const candidateUrls = [];

  for (const item of discovered.privacyPolicy) {
    candidateUrls.push({ kind: 'privacy-policy', url: item.href });
  }
  for (const item of discovered.cookiePolicy) {
    candidateUrls.push({ kind: 'cookie-policy', url: item.href });
  }
  for (const item of discovered.termsOfService) {
    candidateUrls.push({ kind: 'terms-of-service', url: item.href });
  }

  // Fallback probe for /privacy if homepage had no explicit privacy link.
  if (discovered.privacyPolicy.length === 0) {
    candidateUrls.push({
      kind: 'privacy-policy',
      url: new URL('/privacy', targetInfo.origin).toString(),
      fallbackProbe: true,
    });
  }

  const fetchedPages = [];
  const seenUrls = new Set();

  for (const cand of candidateUrls) {
    if (fetchedPages.length >= MAX_POLICY_PAGES_FETCHED) break;
    if (seenUrls.has(cand.url)) continue;
    seenUrls.add(cand.url);

    // Restrict Pass 3 fetches to same-origin (or explicitly authorized scope) to prevent off-site crawl/SSRF.
    let parsedCand;
    try {
      parsedCand = new URL(cand.url);
    } catch {
      continue;
    }
    if (parsedCand.origin !== targetInfo.origin) {
      continue;
    }

    try {
      const res = await safeBoundedFetch(
        cand.url,
        { headers: { Accept: 'text/html,text/plain;q=0.9,*/*;q=0.1' } },
        {
          fetchFn: options.fetchFn,
          lookupFn: options.lookupFn,
          timeoutMs: options.timeoutMs,
          maxBytes: MAX_POLICY_BYTES,
          validationOpts: options.validationOpts,
        }
      );
      if (!res.ok) continue;
      const plain = stripHtmlToPlainText(res.bodyText);
      const sanitizedPlain = sanitizeUntrustedText(plain, 8192);
      const fenced = fenceWebText(plain, 4096);
      const fencedPreview = fenceWebText(plain, 512);
      const safePageUrl = sanitizeDisplayUrl(cand.url);
      if (cand.fallbackProbe && discovered.privacyPolicy.length === 0) {
        discovered.privacyPolicy.push({ href: safePageUrl, text: 'Privacy Policy (well-known path)' });
      }
      fetchedPages.push({
        kind: cand.kind,
        url: safePageUrl,
        status: res.status,
        truncated: res.truncated,
        _analysisText: sanitizedPlain,
        fencedExcerpt: fenced,
        fencedPreview,
      });
    } catch {
      // ignore unreachable fallback probe
    }
  }

  return {
    discoveredSurfaces: discovered,
    fetchedPages,
  };
}

async function fetchSameOriginScripts(targetInfo, scriptSrcs, extraHeaders, options) {
  const scriptBodies = [];
  const discoveredUrls = [];
  const seen = new Set();

  for (const rawUrl of scriptSrcs || []) {
    if (scriptBodies.length >= MAX_SAME_ORIGIN_SCRIPTS_FETCHED) break;
    if (!rawUrl || seen.has(rawUrl)) continue;
    seen.add(rawUrl);

    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      continue;
    }
    if (parsed.origin !== targetInfo.origin) continue;

    try {
      const res = await safeBoundedFetch(
        parsed.toString(),
        { headers: { Accept: 'application/javascript,text/javascript,*/*;q=0.1', ...(extraHeaders || {}) } },
        {
          fetchFn: options.fetchFn,
          lookupFn: options.lookupFn,
          timeoutMs: options.timeoutMs,
          maxBytes: MAX_SCRIPT_BYTES,
          validationOpts: options.validationOpts,
        }
      );
      if (!res.ok || !res.bodyText) continue;
      const body = res.bodyText.slice(0, MAX_SCRIPT_BYTES);
      scriptBodies.push(body);
      for (const dynUrl of extractDynamicScriptUrls(body, targetInfo.origin)) {
        discoveredUrls.push(dynUrl);
      }
    } catch {
      // ignore unreachable same-origin script asset
    }
  }

  return { scriptBodies, discoveredUrls };
}

async function collectWithHttpFallback(targetInfo, rulesBlob, options = {}) {
  const validationOpts = options.validationOpts;

  // Pass 1: Pre-Consent Load (no Sec-GPC header)
  const p1Resp = await safeBoundedFetch(
    targetInfo.url,
    { headers: { Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.1' } },
    {
      fetchFn: options.fetchFn,
      lookupFn: options.lookupFn,
      timeoutMs: options.timeoutMs,
      maxBytes: MAX_HTML_BYTES,
      validationOpts,
    }
  );
  if (p1Resp.status >= 300 && p1Resp.status < 400) {
    throw makeSafeError(
      'WEB_SCAN_REDIRECT_BLOCKED',
      `HTTP ${p1Resp.status} redirect rejected during pre-consent HTTP scan`
    );
  }
  const p1Signals = extractHtmlSignals(p1Resp.bodyText, targetInfo.origin);
  const p1SameOriginJs = await fetchSameOriginScripts(targetInfo, p1Signals.scriptSrcs, {}, options);
  const p1AllScripts = [...p1Signals.inlineScripts, ...p1SameOriginJs.scriptBodies];
  const p1Cookies = parseSetCookieHeaders(p1Resp.setCookies);
  const p1StorageKeys = extractInlineStorageKeys(p1AllScripts);

  const pass1 = {
    status: p1Resp.status,
    headers: p1Resp.headers,
    cookies: p1Cookies,
    storageKeys: p1StorageKeys,
    requestUrls: [...new Set([...p1Signals.resourceUrls, ...p1SameOriginJs.discoveredUrls])],
    scriptSrcs: p1Signals.scriptSrcs,
    inlineScripts: p1AllScripts,
    links: p1Signals.links,
    pageText: stripHtmlToPlainText(p1Resp.bodyText),
  };

  // Pass 2: Sec-GPC: 1 Load + /.well-known/gpc.json
  const p2Resp = await safeBoundedFetch(
    targetInfo.url,
    { headers: { Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.1', 'Sec-GPC': '1', DNT: '1' } },
    {
      fetchFn: options.fetchFn,
      lookupFn: options.lookupFn,
      timeoutMs: options.timeoutMs,
      maxBytes: MAX_HTML_BYTES,
      validationOpts,
    }
  );
  if (p2Resp.status >= 300 && p2Resp.status < 400) {
    throw makeSafeError(
      'WEB_SCAN_REDIRECT_BLOCKED',
      `HTTP ${p2Resp.status} redirect rejected during Sec-GPC HTTP scan`
    );
  }
  const p2Signals = extractHtmlSignals(p2Resp.bodyText, targetInfo.origin);
  const p2SameOriginJs = await fetchSameOriginScripts(
    targetInfo,
    p2Signals.scriptSrcs,
    { 'Sec-GPC': '1', DNT: '1' },
    options
  );
  const p2AllScripts = [...p2Signals.inlineScripts, ...p2SameOriginJs.scriptBodies];
  const p2Cookies = parseSetCookieHeaders(p2Resp.setCookies);
  const p2StorageKeys = extractInlineStorageKeys(p2AllScripts);
  const wellKnownGpc = await fetchGpcWellKnown(targetInfo, options);

  const pass2 = {
    status: p2Resp.status,
    headers: p2Resp.headers,
    cookies: p2Cookies,
    storageKeys: p2StorageKeys,
    requestUrls: [...new Set([...p2Signals.resourceUrls, ...p2SameOriginJs.discoveredUrls])],
    scriptSrcs: p2Signals.scriptSrcs,
    inlineScripts: p2AllScripts,
    links: p2Signals.links,
    wellKnownGpc,
  };

  // Pass 3: Live Policy Discovery & Fetch
  const pass3 = await fetchDiscoveredPolicies(targetInfo, pass1.links, rulesBlob, options);

  return {
    collector: 'http-fallback',
    pass1,
    pass2,
    pass3,
  };
}

function extractInlineStorageKeys(inlineScripts) {
  const keys = [];
  const re = /\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*['"]([^'"]{1,80})['"]/gi;
  for (const script of inlineScripts || []) {
    const stripped = stripCommentsPreserveLines(script, '.js');
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(stripped)) !== null) {
      keys.push(sanitizeWebSnippet(m[1], 80));
    }
  }
  return [...new Set(keys)];
}

// ---------------------------------------------------------------------------
// 4. 3-Pass Privacy Analysis Engine
// ---------------------------------------------------------------------------

function hostMatchesPattern(hostname, patternHost) {
  const h = normalizeHostname(hostname);
  const p = normalizeHostname(patternHost);
  if (!h || !p) return false;
  return h === p || h.endsWith('.' + p);
}

function detectTrackersInPass(passData, targetHostname, rulesBlob) {
  const detected = new Map();
  const addHit = (tracker, evidence) => {
    const existing = detected.get(tracker.id);
    if (existing) {
      if (evidence && !existing.evidence.includes(evidence) && existing.evidence.length < 5) {
        existing.evidence.push(evidence);
      }
      return;
    }
    detected.set(tracker.id, {
      id: tracker.id,
      name: tracker.name,
      vendor: tracker.vendor,
      category: tracker.category,
      essential: Boolean(tracker.essential),
      requiresConsent: Boolean(tracker.requiresConsent),
      gpcSuppressible: Boolean(tracker.gpcSuppressible),
      policyKeywords: tracker.policyKeywords || [tracker.id],
      evidence: evidence ? [evidence] : [],
    });
  };

  const strippedInlineScripts = (passData.inlineScripts || []).map((s) =>
    stripCommentsPreserveLines(s, '.js')
  );
  const inlineText = strippedInlineScripts.join('\n');
  const inlineUrls = extractDynamicScriptUrls(inlineText, `https://${targetHostname || 'localhost'}`);
  const urls = [...new Set([...(passData.requestUrls || []), ...(passData.scriptSrcs || []), ...inlineUrls])];

  for (const tracker of rulesBlob.trackers || []) {
    // 1. Check outbound URL hosts and script URL patterns
    for (const rawUrl of urls) {
      let parsed;
      try {
        parsed = new URL(rawUrl);
      } catch {
        continue;
      }
      const reqHost = normalizeHostname(parsed.hostname);
      const isThirdParty = reqHost && reqHost !== targetHostname;
      if (isThirdParty && (tracker.hosts || []).some((h) => hostMatchesPattern(reqHost, h))) {
        addHit(tracker, `host:${sanitizeWebSnippet(reqHost, 80)}`);
        continue;
      }
      const urlLower = rawUrl.toLowerCase();
      if ((tracker.scriptPatterns || []).some((pat) => urlLower.includes(pat.toLowerCase()))) {
        addHit(tracker, `script:${sanitizeWebSnippet(parsed.hostname + parsed.pathname, 80)}`);
      }
    }

    // 2. Check inline script init calls against tracker scriptPatterns
    if (inlineText) {
      const lowerInline = inlineText.toLowerCase();
      for (const pat of tracker.scriptPatterns || []) {
        if (lowerInline.includes(pat.toLowerCase())) {
          addHit(tracker, `inline:${sanitizeWebSnippet(pat, 60)}`);
          break;
        }
      }
    }

    // 3. Check cookies matching tracker prefixes
    for (const c of passData.cookies || []) {
      const cname = String(c.name || '');
      if ((tracker.cookiePrefixes || []).some((pref) => cname.toLowerCase().startsWith(pref.toLowerCase()))) {
        addHit(tracker, `cookie:${sanitizeWebSnippet(cname, 48)}`);
      }
    }

    // 4. Check client storage keys
    for (const key of passData.storageKeys || []) {
      const kLower = String(key || '').toLowerCase();
      const rawKey = kLower.includes(':') ? kLower.slice(kLower.indexOf(':') + 1) : kLower;
      if ((tracker.storageKeys || []).some((pref) => rawKey.startsWith(pref.toLowerCase()))) {
        addHit(tracker, `storage:${sanitizeWebSnippet(key, 60)}`);
      }
    }
  }

  return [...detected.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

function classifyCookies(cookies, targetProtocol, rulesBlob) {
  const trackingPrefixes = rulesBlob.cookieRules.trackingPrefixes || [];
  const authRegexes = (rulesBlob.cookieRules.authSessionPatterns || []).map((p) => new RegExp(p, 'i'));
  const reqs = rulesBlob.cookieRules.securityRequirements;

  const audited = [];
  const preConsentTrackingCookies = [];
  const insecureCookies = [];
  const excessiveLifetimeCookies = [];

  for (const c of cookies || []) {
    const name = sanitizeWebSnippet(c.name, 80);
    if (!name) continue;
    const nameLower = name.toLowerCase();
    const trackingMatch = trackingPrefixes.find((tp) => nameLower.startsWith(tp.prefix.toLowerCase()));
    const isAuth = authRegexes.some((re) => re.test(name));
    const category = trackingMatch ? trackingMatch.category : isAuth ? 'auth-session' : 'other';
    const nonEssential = Boolean(trackingMatch && trackingMatch.essential === false);

    const issues = [];
    if (isAuth && reqs.requireHttpOnlyForAuth && !c.httpOnly) {
      issues.push('missing-HttpOnly');
    }
    if (!c.secure && (targetProtocol === 'https:' || isAuth || nonEssential || String(c.sameSite || '').toLowerCase() === 'none')) {
      issues.push('missing-Secure');
    }
    if (!c.sameSite) {
      issues.push('missing-SameSite');
    } else if (c.sameSite === 'Invalid' || !hasOwn(VALID_SAMESITE_MAP, String(c.sameSite).toLowerCase())) {
      issues.push('invalid-SameSite');
    } else if (String(c.sameSite).toLowerCase() === 'none' && !c.secure) {
      issues.push('SameSite-None-without-Secure');
    }

    const excessiveLifetime =
      nonEssential &&
      typeof c.lifetimeDays === 'number' &&
      c.lifetimeDays > reqs.maxNonEssentialLifetimeDays;

    const entry = {
      name,
      category,
      trackerId: trackingMatch ? trackingMatch.trackerId : null,
      nonEssential,
      isAuth,
      httpOnly: Boolean(c.httpOnly),
      secure: Boolean(c.secure),
      sameSite: c.sameSite || null,
      lifetimeDays: c.lifetimeDays,
      issues,
    };
    audited.push(entry);

    if (nonEssential) preConsentTrackingCookies.push(entry);
    if (issues.length > 0) insecureCookies.push(entry);
    if (excessiveLifetime) excessiveLifetimeCookies.push(entry);
  }

  return {
    total: audited.length,
    cookies: audited,
    preConsentTrackingCookies,
    insecureCookies,
    excessiveLifetimeCookies,
  };
}

function evaluateWebAudit(targetInfo, collected, rulesBlob) {
  const rulesById = new Map(rulesBlob.rules.map((r) => [r.id, r]));
  const findings = [];

  const pushFinding = (ruleId, message, details = {}) => {
    const rule = rulesById.get(ruleId);
    if (!rule) return;
    findings.push({
      ruleId: rule.id,
      name: rule.name,
      severity: details.severity || rule.severity,
      sarifLevel: details.sarifLevel || rule.sarifLevel,
      gate: rule.gate,
      pass: rule.pass,
      domainFloor: Boolean(rule.domainFloor),
      cwe: [...rule.cwe],
      statutes: [...rule.statutes],
      remediation: rule.remediation,
      route: targetInfo.displayUrl || sanitizeDisplayUrl(targetInfo.url),
      message: sanitizeWebSnippet(message, 280),
      ...(details.fencedEvidence ? { fencedEvidence: details.fencedEvidence } : {}),
    });
  };

  // --- Pass 1: Pre-Consent Load ---
  const pass1Trackers = detectTrackersInPass(collected.pass1, targetInfo.hostname, rulesBlob);
  const preConsentTrackers = pass1Trackers.filter((t) => t.requiresConsent && !t.essential);
  const cookieAudit = classifyCookies(collected.pass1.cookies, targetInfo.protocol, rulesBlob);

  if (preConsentTrackers.length > 0) {
    const names = preConsentTrackers.map((t) => `${t.id} (${t.category})`).join(', ');
    pushFinding(
      'REDLINE-WEB-001',
      `Pre-consent non-essential tracker(s) fired before user opt-in: ${names}`
    );
  }

  const preConsentStorageHits = (collected.pass1.storageKeys || []).filter((k) => {
    const rawKey = String(k).includes(':') ? String(k).slice(String(k).indexOf(':') + 1).toLowerCase() : String(k).toLowerCase();
    return rulesBlob.trackers.some((t) => t.requiresConsent && (t.storageKeys || []).some((p) => rawKey.startsWith(p.toLowerCase())));
  });

  if (cookieAudit.preConsentTrackingCookies.length > 0 || preConsentStorageHits.length > 0) {
    const cNames = cookieAudit.preConsentTrackingCookies.map((c) => c.name);
    const items = [...cNames, ...preConsentStorageHits].slice(0, 8).join(', ');
    pushFinding(
      'REDLINE-WEB-002',
      `Pre-consent non-essential tracking cookie/storage written prior to opt-in: ${items}`
    );
  }

  if (cookieAudit.insecureCookies.length > 0) {
    const desc = cookieAudit.insecureCookies
      .slice(0, 6)
      .map((c) => `${c.name} [${c.issues.join(', ')}]`)
      .join('; ');
    pushFinding(
      'REDLINE-WEB-003',
      `Cookie security attribute gap(s) detected: ${desc}`
    );
  }

  if (cookieAudit.excessiveLifetimeCookies.length > 0) {
    const desc = cookieAudit.excessiveLifetimeCookies
      .slice(0, 5)
      .map((c) => `${c.name} (${c.lifetimeDays}d)`)
      .join(', ');
    pushFinding(
      'REDLINE-WEB-011',
      `Non-essential tracking cookie lifetime exceeds 395-day ceiling: ${desc}`
    );
  }

  // --- Pass 2: Sec-GPC: 1 & Privacy Headers ---
  const pass2Trackers = detectTrackersInPass(collected.pass2, targetInfo.hostname, rulesBlob);
  const pass2Suppressible = pass2Trackers.filter((t) => t.gpcSuppressible);
  const pass2CookieAudit = classifyCookies(collected.pass2.cookies, targetInfo.protocol, rulesBlob);
  const pass1Suppressible = pass1Trackers.filter((t) => t.gpcSuppressible);
  const wellKnownGpc = (collected.pass2 && collected.pass2.wellKnownGpc) || { present: false, valid: false, gpc: false };

  const gpcIgnoredTrackers = pass2Suppressible.map((t) => t.id);
  const gpcIgnoredCookies = pass2CookieAudit.preConsentTrackingCookies.map((c) => c.name);
  const gpcViolated =
    gpcIgnoredTrackers.length > 0 ||
    gpcIgnoredCookies.length > 0 ||
    (pass1Suppressible.length > 0 && !wellKnownGpc.valid);

  const pass2SuppressibleIds = new Set(pass2Suppressible.map((t) => t.id));
  const gpcStatus = {
    wellKnownPresent: Boolean(wellKnownGpc.present),
    wellKnownValid: Boolean(wellKnownGpc.valid),
    honored: !gpcViolated,
    suppressedCount: pass1Suppressible.filter((t) => !pass2SuppressibleIds.has(t.id)).length,
    persistingTrackersUnderGpc: gpcIgnoredTrackers,
    persistingCookiesUnderGpc: gpcIgnoredCookies,
  };

  if (gpcViolated) {
    const parts = [];
    if (gpcIgnoredTrackers.length > 0) parts.push(`trackers still active under Sec-GPC: 1 (${gpcIgnoredTrackers.join(', ')})`);
    if (gpcIgnoredCookies.length > 0) parts.push(`tracking cookies still set under Sec-GPC: 1 (${gpcIgnoredCookies.join(', ')})`);
    if (!wellKnownGpc.valid) parts.push('/.well-known/gpc.json missing or gpc !== true');
    pushFinding('REDLINE-WEB-004', `Global Privacy Control (Sec-GPC: 1) non-compliance: ${parts.join('; ')}`);
  }

  // Header checks (flag explicitly unsafe headers, or missing guards when trackers are active)
  const headers = (collected.pass1 && collected.pass1.headers) || {};
  const hasActiveTrackers = pass1Trackers.length > 0;
  const refPol = String(headers['referrer-policy'] || '').toLowerCase().trim();
  const unsafeRefPols = rulesBlob.privacySignals.headers.referrerPolicy.unsafe;
  if (unsafeRefPols.some((u) => refPol.includes(u)) || (!refPol && hasActiveTrackers)) {
    pushFinding(
      'REDLINE-WEB-008',
      refPol
        ? `Unsafe Referrer-Policy "${refPol}" risks URL PII/token leakage to third parties`
        : 'Missing Referrer-Policy header on page loading third-party trackers'
    );
  }

  const permPol = String(headers['permissions-policy'] || '').toLowerCase().trim();
  if (/browsing-topics\s*=\s*\*|interest-cohort\s*=\s*\*/i.test(permPol) || (!permPol && hasActiveTrackers)) {
    pushFinding(
      'REDLINE-WEB-009',
      permPol
        ? 'Permissions-Policy explicitly allows ad-targeting Topics/FLoC APIs'
        : 'Missing Permissions-Policy header on page loading third-party trackers'
    );
  }

  const csp = String(headers['content-security-policy'] || '').toLowerCase().trim();
  const cspWildcardScript = /(?:script-src|connect-src|default-src)[^;]*(?:\s\*|\shttp:)/i.test(csp);
  if (cspWildcardScript || (!csp && hasActiveTrackers)) {
    pushFinding(
      'REDLINE-WEB-010',
      csp
        ? 'Content-Security-Policy permits wildcard (*) or insecure http: script/connect egress'
        : 'Missing Content-Security-Policy egress guard on page loading third-party scripts'
    );
  }

  // --- Pass 3: Live Policy-Matches-Site Drift ---
  const pass3 = collected.pass3 || { discoveredSurfaces: {}, fetchedPages: [] };
  const surfaces = pass3.discoveredSurfaces || {};
  const fetchedPages = pass3.fetchedPages || [];

  // Inspect ONLY sanitized/fenced policy text (neutralizing injection/wire-tags/secrets).
  const combinedPolicyPlain = fetchedPages
    .map((p) => p._analysisText || p.sanitizedText || '')
    .join('\n');
  const combinedPolicyLower = combinedPolicyPlain.toLowerCase();
  const fencedPolicySample = fetchedPages.length > 0 ? fetchedPages[0].fencedExcerpt : null;

  const claimsSpec = rulesBlob.policySurfaces.contradictionClaims;
  const claimsNoTracking = (claimsSpec.noTrackingPatterns || []).some((p) => new RegExp(p, 'i').test(combinedPolicyPlain));
  const claimsNoCookies = (claimsSpec.noCookiesPatterns || []).some((p) => new RegExp(p, 'i').test(combinedPolicyPlain));
  const claimsNoCookiesBlanket =
    /\b(?:no|zero|never\s+use|do\s+not\s+use|don't\s+use)\s+(?:(?:tracking|analytics|third[- ]?party)\s+(?:or|and)\s+)?cookies\b|\bcookie[- ]?free\b|\bzero\s+cookies\b/i.test(
      combinedPolicyPlain
    );

  const contradictions = [];
  const undisclosedTrackers = [];

  if (claimsNoTracking && preConsentTrackers.length > 0) {
    const msg = `Live privacy policy claims zero tracking/analytics, but site fired: ${preConsentTrackers.map((t) => t.id).join(', ')}`;
    contradictions.push({ kind: 'no-tracking-contradiction', observed: preConsentTrackers.map((t) => t.id), message: msg });
    pushFinding('REDLINE-WEB-005', msg, { fencedEvidence: fencedPolicySample });
  }

  // Blanket "no cookies / cookie-free" claims contradict any cookie; qualified "no tracking/third-party cookies"
  // claims only contradict non-essential tracking cookies (not strictly necessary auth/session cookies).
  const contradictingCookies = claimsNoCookiesBlanket
    ? cookieAudit.cookies
    : cookieAudit.preConsentTrackingCookies;
  if (claimsNoCookies && contradictingCookies.length > 0) {
    const msg = `Live privacy policy claims zero cookies, but site set cookie(s): ${contradictingCookies.map((c) => c.name).slice(0, 6).join(', ')}`;
    contradictions.push({ kind: 'no-cookies-contradiction', observed: contradictingCookies.map((c) => c.name).slice(0, 6), message: msg });
    pushFinding('REDLINE-WEB-005', msg, { fencedEvidence: fencedPolicySample });
  }

  for (const tracker of pass1Trackers) {
    const keywords = tracker.policyKeywords || [tracker.id];
    const disclosed = fetchedPages.length > 0 && keywords.some((kw) => combinedPolicyLower.includes(String(kw).toLowerCase()));
    if (!disclosed) {
      undisclosedTrackers.push(tracker.id);
    }
  }

  if (undisclosedTrackers.length > 0) {
    pushFinding(
      'REDLINE-WEB-006',
      fetchedPages.length === 0
        ? `Observed tracker(s) (${undisclosedTrackers.join(', ')}) with no discoverable live Privacy Policy`
        : `Observed tracker(s) missing from live Privacy/Cookie Policy: ${undisclosedTrackers.join(', ')}`
    );
  }

  const hasPrivacyLink = Array.isArray(surfaces.privacyPolicy) && surfaces.privacyPolicy.length > 0;
  const hasDoNotSellLink = Array.isArray(surfaces.doNotSellOrShare) && surfaces.doNotSellOrShare.length > 0;
  const hasDsarLink = Array.isArray(surfaces.dsarAndDeletion) && surfaces.dsarAndDeletion.length > 0;
  const hasAdTrackers = pass1Trackers.some((t) => t.category === 'advertising');

  const missingSurfaces = [];
  if (!hasPrivacyLink && fetchedPages.length === 0) missingSurfaces.push('Privacy Policy');
  if (hasAdTrackers && !hasDoNotSellLink && !wellKnownGpc.valid) missingSurfaces.push('Do Not Sell or Share opt-out');
  if (hasActiveTrackers && !hasDsarLink && !/\b(?:delete\s+(?:your\s+)?(?:account|data)|data\s+subject\s+request|dsar|right\s+to\s+erasure)\b/i.test(combinedPolicyPlain)) {
    missingSurfaces.push('DSAR / deletion portal');
  }
  if (missingSurfaces.length > 0) {
    pushFinding('REDLINE-WEB-007', `Missing discoverable privacy surface(s): ${missingSurfaces.join(', ')}`);
  }

  // AI widget disclosure & COPPA age-gate check (`REDLINE-WEB-012`)
  const combinedPageAndPolicy = `${sanitizeUntrustedText(collected.pass1.pageText || '', 4096)}\n${combinedPolicyPlain}`;
  const hasAiWidget = pass1Trackers.some((t) => t.category === 'ai-widget');
  const hasAiDisclosure = (claimsSpec.aiDisclosurePatterns || []).some((p) => new RegExp(p, 'i').test(combinedPageAndPolicy));
  if (hasAiWidget && !hasAiDisclosure) {
    pushFinding('REDLINE-WEB-012', 'Embedded AI assistant/widget detected without visible AI transparency disclosure');
  }
  const policyWithoutCoppaDisclaimer = combinedPageAndPolicy.replace(
    /\b(?:not\s+(?:directed|intended|designed|targeted)\s+(?:to|at|for)|do\s+not\s+knowingly\s+collect\s+(?:personal\s+)?(?:information|data)\s+from)\s+children(?:\s+under[- ]?(?:the\s+age\s+of\s+)?13)?\b/gi,
    ' '
  );
  const hasMinorsCue = (claimsSpec.minorsSurfacePatterns || []).some((p) => new RegExp(p, 'i').test(policyWithoutCoppaDisclaimer));
  const hasAgeGate = (claimsSpec.ageGatePatterns || []).some((p) => new RegExp(p, 'i').test(combinedPageAndPolicy));
  if (hasMinorsCue && !hasAgeGate) {
    pushFinding('REDLINE-WEB-012', 'Child/minors-directed web surface detected without age-gate or verifiable parental consent cues');
  }

  // --- Gate & Verdict Rollup ---
  const gateFindings = (gateName) => findings.filter((f) => f.gate === gateName);
  const computeGateStatus = (list) => {
    if (list.some((f) => f.severity === 'BLOCK' || f.severity === 'FAIL')) return 'FAIL';
    if (list.some((f) => f.severity === 'WARN')) return 'WARN';
    return 'PASS';
  };

  const policyFindings = gateFindings('policy-matches-code');
  const regFindings = gateFindings('regulatory-ready');
  const policyGate = computeGateStatus(policyFindings);
  const regGate = computeGateStatus(regFindings);
  const licenseGate = 'PASS'; // Live web scan does not inspect repo lockfiles

  const hasBlock = findings.some((f) => f.severity === 'BLOCK');
  const hasFail = findings.some((f) => f.severity === 'FAIL');
  const hasWarn = findings.some((f) => f.severity === 'WARN');

  const verdict = hasBlock ? 'BLOCK' : hasFail || hasWarn ? 'HOLD' : 'CLEAR';
  const risk = hasBlock ? 'CRITICAL' : hasFail ? 'HIGH' : hasWarn ? 'MED' : 'LOW';

  const policyDrift = {
    policyPagesFetched: fetchedPages.map((p) => ({
      kind: p.kind,
      url: sanitizeDisplayUrl(p.url),
      status: p.status,
      fencedExcerpt: p.fencedExcerpt,
      fencedPreview: p.fencedPreview || p.fencedExcerpt,
    })),
    surfacesFound: {
      privacyPolicy: hasPrivacyLink,
      cookiePolicy: Array.isArray(surfaces.cookiePolicy) && surfaces.cookiePolicy.length > 0,
      termsOfService: Array.isArray(surfaces.termsOfService) && surfaces.termsOfService.length > 0,
      doNotSellOrShare: hasDoNotSellLink,
      dsarAndDeletion: hasDsarLink,
    },
    contradictions,
    undisclosedTrackers,
    missingSurfaces,
  };

  return {
    framing: REQUIRED_FRAMING,
    verdict,
    risk,
    gates: {
      policyMatchesCode: policyGate,
      licenseClean: licenseGate,
      regulatoryReady: regGate,
    },
    collector: collected.collector,
    target: {
      url: targetInfo.displayUrl || sanitizeDisplayUrl(targetInfo.url),
      origin: targetInfo.origin,
      hostname: targetInfo.hostname,
      loopback: targetInfo.loopback,
      authSource: targetInfo.authSource,
    },
    rulesetSha256: rulesBlob.rulesetSha256,
    preConsentTrackers: preConsentTrackers.map((t) => ({
      id: t.id,
      name: t.name,
      category: t.category,
      evidence: t.evidence,
    })),
    cookieAudit: {
      total: cookieAudit.total,
      preConsentTrackingCount: cookieAudit.preConsentTrackingCookies.length,
      insecureCount: cookieAudit.insecureCookies.length,
      excessiveLifetimeCount: cookieAudit.excessiveLifetimeCookies.length,
      cookies: cookieAudit.cookies,
    },
    gpcStatus,
    policyDrift,
    findings,
    truncated: false,
    artifactPath: null,
  };
}

// ---------------------------------------------------------------------------
// 5. Output Emitters (Compact <= 8 KiB JSON, SARIF v2.1.0, [REDLINE-REVIEW])
// ---------------------------------------------------------------------------

function formatRelativeArtifactPath(artifactPath, root) {
  if (!artifactPath) return null;
  const resolved = path.resolve(artifactPath);
  const absRoot = path.resolve(root || process.cwd());
  if (resolved.startsWith(absRoot + path.sep)) {
    return path.relative(absRoot, resolved).replace(/\\/g, '/');
  }
  return path.basename(resolved);
}

function buildCompactJsonSummary(fullResult, options = {}) {
  const maxBytes = Math.min(Number(options.maxBytes) || MAX_OUTPUT_BYTES, MAX_OUTPUT_BYTES);
  const base = {
    framing: REQUIRED_FRAMING,
    verdict: fullResult.verdict,
    risk: fullResult.risk,
    gates: fullResult.gates,
    collector: fullResult.collector,
    target: fullResult.target,
    preConsentTrackers: fullResult.preConsentTrackers.map((t) => ({
      id: t.id,
      category: t.category,
      evidence: (t.evidence || []).slice(0, 2),
    })),
    cookieAudit: {
      total: fullResult.cookieAudit.total,
      preConsentTrackingCount: fullResult.cookieAudit.preConsentTrackingCount,
      insecureCount: fullResult.cookieAudit.insecureCount,
      excessiveLifetimeCount: fullResult.cookieAudit.excessiveLifetimeCount,
      flaggedCookies: (fullResult.cookieAudit.cookies || [])
        .filter((c) => c.nonEssential || (c.issues && c.issues.length > 0))
        .slice(0, 10)
        .map((c) => ({ name: c.name, category: c.category, issues: c.issues })),
    },
    gpcStatus: fullResult.gpcStatus,
    policyDrift: {
      policyPagesCount: fullResult.policyDrift.policyPagesFetched.length,
      surfacesFound: fullResult.policyDrift.surfacesFound,
      contradictions: fullResult.policyDrift.contradictions.map((c) => ({
        kind: c.kind,
        observed: c.observed,
        message: sanitizeWebSnippet(c.message, 160),
      })),
      undisclosedTrackers: fullResult.policyDrift.undisclosedTrackers,
      missingSurfaces: fullResult.policyDrift.missingSurfaces,
      fencedPolicyPreview:
        fullResult.policyDrift.policyPagesFetched.length > 0
          ? fullResult.policyDrift.policyPagesFetched[0].fencedPreview ||
            fullResult.policyDrift.policyPagesFetched[0].fencedExcerpt
          : null,
    },
    findings: fullResult.findings.map((f) => ({
      ruleId: f.ruleId,
      severity: f.severity,
      gate: f.gate,
      pass: f.pass,
      message: sanitizeWebSnippet(f.message, 200),
    })),
    truncated: Boolean(options.truncated),
    artifactPath: options.artifactPath ? formatRelativeArtifactPath(options.artifactPath, options.root) : null,
  };

  if (Buffer.byteLength(JSON.stringify(base), 'utf8') <= maxBytes) {
    return base;
  }

  const trimmed = { ...base, findings: [...base.findings], truncated: true };
  if (trimmed.policyDrift && trimmed.policyDrift.fencedPolicyPreview) {
    trimmed.policyDrift = { ...trimmed.policyDrift, fencedPolicyPreview: null };
  }
  while (trimmed.findings.length > 0 && Buffer.byteLength(JSON.stringify(trimmed), 'utf8') > maxBytes) {
    trimmed.findings.pop();
  }
  while (trimmed.preConsentTrackers.length > 0 && Buffer.byteLength(JSON.stringify(trimmed), 'utf8') > maxBytes) {
    trimmed.preConsentTrackers.pop();
  }
  if (Buffer.byteLength(JSON.stringify(trimmed), 'utf8') <= maxBytes) {
    return trimmed;
  }
  return enforceOutputBudget(trimmed, maxBytes).payload;
}

function mapRedlineSeverityToTinFoil(severity) {
  if (severity === 'BLOCK') return 'critical';
  if (severity === 'FAIL') return 'high';
  if (severity === 'WARN') return 'low';
  return 'medium';
}

function buildSarifReport(fullResult, rulesBlob) {
  const sarifRules = (rulesBlob.rules || []).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.shortDescription },
    fullDescription: { text: `${r.shortDescription} (${r.statutes.join(', ')})` },
    help: { text: r.remediation },
    defaultConfiguration: { level: r.sarifLevel || 'warning' },
    properties: {
      tags: ['privacy', r.gate, r.pass, ...r.cwe],
      cwe: [...r.cwe],
      statutes: [...r.statutes],
      rubricIds: [...(r.statutoryMapping ? r.statutoryMapping.rubricIds : [])],
      lawControlIds: [...(r.statutoryMapping ? r.statutoryMapping.lawControlIds : [])],
      severity: mapRedlineSeverityToTinFoil(r.severity),
      redlineSeverity: r.severity,
      framing: REQUIRED_FRAMING,
    },
  }));

  const sarifResults = (fullResult.findings || []).map((f) => {
    const safeRoute = sanitizeDisplayUrl(f.route || fullResult.target.url);
    const fingerprint = sha256Hex(`${f.ruleId}|${safeRoute}|${f.message}`).slice(0, 32);
    return {
      ruleId: f.ruleId,
      level: f.sarifLevel || (f.severity === 'BLOCK' ? 'error' : f.severity === 'FAIL' ? 'warning' : 'note'),
      message: {
        text: sanitizeWebSnippet(f.message, 320),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: safeRoute,
            },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprint,
      },
      properties: {
        framing: REQUIRED_FRAMING,
        severity: mapRedlineSeverityToTinFoil(f.severity),
        redlineSeverity: f.severity,
        gate: f.gate,
        pass: f.pass,
        route: safeRoute,
        verification: 'dast-confirmed',
        cwe: [...(f.cwe || [])],
        statutes: [...(f.statutes || [])],
        remediation: f.remediation || '',
        ...(f.fencedEvidence ? { fencedEvidence: f.fencedEvidence } : {}),
      },
    };
  });

  return {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: SCANNER_NAME,
            version: SCANNER_VERSION,
            informationUri: SCANNER_INFO_URI,
            rules: sarifRules,
          },
        },
        properties: {
          framing: REQUIRED_FRAMING,
          verdict: fullResult.verdict,
          risk: fullResult.risk,
          collector: fullResult.collector,
          rulesetSha256: fullResult.rulesetSha256,
        },
        results: sarifResults,
      },
    ],
  };
}

function buildWebRedlineReview(fullResult) {
  const policyFindings = fullResult.findings.filter((f) => f.gate === 'policy-matches-code');
  const regFindings = fullResult.findings.filter((f) => f.gate === 'regulatory-ready');

  return buildRedlineReview({
    id: 'RL-WEB-01',
    scope: `web-privacy-scan:${fullResult.target.hostname || 'target'}`,
    policyReport: {
      gate: fullResult.gates.policyMatchesCode,
      detectedSignals: fullResult.preConsentTrackers,
      contradictions: fullResult.policyDrift.contradictions,
      findings: policyFindings.map((f) => ({
        severity: f.severity,
        kind: f.ruleId,
        message: f.message,
      })),
    },
    licenseReport: {
      gate: 'PASS',
      totalScanned: 0,
      findings: [],
    },
    regulatoryReport: {
      gate: fullResult.gates.regulatoryReady,
      findings: regFindings.map((f) => ({
        severity: f.severity,
        kind: f.ruleId,
        message: f.message,
      })),
    },
  });
}

function saveArtifactFile(contentObj, options = {}) {
  const root = path.resolve(options.root || process.cwd());
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  const ext = options.ext || 'json';
  const targetPath = options.outPath
    ? path.resolve(options.outPath)
    : path.resolve(root, DEFAULT_ARTIFACT_DIR_REL, `scan-${timestamp}.${ext}`);

  assertNoSymlinkAncestors(path.dirname(targetPath), 'redline-web artifact dir');
  const serialized = JSON.stringify(contentObj, null, 2) + '\n';
  atomicWriteFileSafe(targetPath, serialized, {
    mode: 0o644,
    label: path.basename(targetPath),
  });
  return targetPath;
}

// ---------------------------------------------------------------------------
// 6. Main Programmatic Orchestrator (`runWebPrivacyScan`)
// ---------------------------------------------------------------------------

async function runWebPrivacyScan(targetUrl, options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const validationOpts = {
    enclave: opts.enclave,
    env: opts.env || process.env,
    root: opts.root || process.cwd(),
    ledger: opts.ledger,
    compartment: opts.compartment,
    authorized: Boolean(opts.authorized),
    scopeFile: opts.scopeFile || null,
  };

  // Fail closed on enclave, scheme, SSRF/metadata, and authorization BEFORE any I/O.
  const targetInfo = validateTargetUrl(targetUrl, validationOpts);

  const rulesBlob = opts.rulesBlob || generateWebRulesBlob({
    enclave: false,
    env: validationOpts.env,
    root: validationOpts.root,
    crewConfigDir: opts.crewConfigDir,
  });

  let collected;
  if (typeof opts.collectorFn === 'function') {
    collected = await opts.collectorFn(targetInfo, rulesBlob, {
      ...opts,
      validationOpts,
    });
  } else {
    const mode = String(opts.collector || 'auto').toLowerCase();
    if (mode === 'chromium') {
      collected = await collectWithChromium(targetInfo, rulesBlob, {
        ...opts,
        validationOpts,
      });
    } else if (mode === 'http' || mode === 'http-fallback') {
      collected = await collectWithHttpFallback(targetInfo, rulesBlob, {
        ...opts,
        validationOpts,
      });
    } else {
      // Auto mode: use Chromium when Playwright is installed and no custom fetchFn was injected;
      // otherwise seamlessly use zero-dependency HTTP/HTML fallback.
      const hasInjectedFetch = typeof opts.fetchFn === 'function';
      const pw = hasInjectedFetch ? null : (opts.playwrightModule || tryResolvePlaywright(opts.env));
      if (pw && pw.chromium) {
        collected = await collectWithChromium(targetInfo, rulesBlob, {
          ...opts,
          playwrightModule: pw,
          validationOpts,
        });
      } else {
        collected = await collectWithHttpFallback(targetInfo, rulesBlob, {
          ...opts,
          validationOpts,
        });
      }
    }
  }

  const fullResult = evaluateWebAudit(targetInfo, collected, rulesBlob);
  const sarif = buildSarifReport(fullResult, rulesBlob);
  const review = buildWebRedlineReview(fullResult);

  let artifactPath = null;
  if (opts.saveArtifact) {
    artifactPath = saveArtifactFile(fullResult, {
      root: validationOpts.root,
      outPath: opts.format === 'json' && opts.out ? opts.out : null,
      ext: 'json',
    });
    fullResult.artifactPath = artifactPath;
  }

  const compactSummary = buildCompactJsonSummary(fullResult, {
    artifactPath,
    root: validationOpts.root,
    maxBytes: opts.maxBytes || MAX_OUTPUT_BYTES,
  });

  return {
    summary: compactSummary,
    fullResult,
    sarif,
    review,
    rulesBlob,
  };
}

// ---------------------------------------------------------------------------
// 7. CLI Argument Parser & Entrypoint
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
    url: null,
    format: 'json',
    authorized: false,
    scopeFile: null,
    enclave: false,
    saveArtifact: false,
    out: null,
    collector: 'auto',
    timeoutMs: DEFAULT_TIMEOUT_MS,
    root: process.cwd(),
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--authorized') {
      opts.authorized = true;
    } else if (a === '--enclave') {
      opts.enclave = true;
    } else if (a === '--save-artifact') {
      opts.saveArtifact = true;
    } else if (a === '--url' || a === '--target') {
      opts.url = requireFlagValue(argv, i, a);
      i += 1;
    } else if (a.startsWith('--url=')) {
      const val = a.slice('--url='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --url');
      opts.url = val;
    } else if (a.startsWith('--target=')) {
      const val = a.slice('--target='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --target');
      opts.url = val;
    } else if (a === '--format') {
      opts.format = requireFlagValue(argv, i, '--format').toLowerCase();
      i += 1;
    } else if (a.startsWith('--format=')) {
      const val = a.slice('--format='.length).trim().toLowerCase();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --format');
      opts.format = val;
    } else if (a === '--scope-file') {
      opts.scopeFile = requireFlagValue(argv, i, '--scope-file');
      i += 1;
    } else if (a.startsWith('--scope-file=')) {
      const val = a.slice('--scope-file='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --scope-file');
      opts.scopeFile = val;
    } else if (a === '--out') {
      opts.out = requireFlagValue(argv, i, '--out');
      i += 1;
    } else if (a.startsWith('--out=')) {
      const val = a.slice('--out='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --out');
      opts.out = val;
    } else if (a === '--collector') {
      opts.collector = requireFlagValue(argv, i, '--collector').toLowerCase();
      i += 1;
    } else if (a.startsWith('--collector=')) {
      const val = a.slice('--collector='.length).trim().toLowerCase();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --collector');
      opts.collector = val;
    } else if (a === '--timeout-ms') {
      opts.timeoutMs = normalizeTimeoutMs(requireFlagValue(argv, i, '--timeout-ms'));
      i += 1;
    } else if (a.startsWith('--timeout-ms=')) {
      const val = a.slice('--timeout-ms='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --timeout-ms');
      opts.timeoutMs = normalizeTimeoutMs(val);
    } else if (a === '--root') {
      opts.root = requireFlagValue(argv, i, '--root');
      i += 1;
    } else if (a.startsWith('--root=')) {
      const val = a.slice('--root='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --root');
      opts.root = val;
    } else if (!a.startsWith('-') && !opts.url) {
      opts.url = a;
    } else {
      throw makeSafeError('CLI_INVALID_ARGS', `Unknown option: ${scrubString(a, 64)}`);
    }
  }

  if (!['json', 'sarif', 'review'].includes(opts.format)) {
    throw makeSafeError('CLI_INVALID_ARGS', `Unsupported --format "${scrubString(opts.format, 32)}": expected json, sarif, or review`);
  }
  if (!['auto', 'chromium', 'http', 'http-fallback'].includes(opts.collector)) {
    throw makeSafeError('CLI_INVALID_ARGS', `Unsupported --collector "${scrubString(opts.collector, 32)}": expected auto, chromium, or http`);
  }

  return opts;
}

function printUsage() {
  console.log([
    'RedLine Authorization-Gated 3-Pass Privacy Web Scanner & SARIF v2.1.0 Emitter',
    '',
    'Usage: node engine/web-scanner.js <url> [options]',
    '',
    'Options:',
    '  --url, --target <url>     Target http(s) URL (loopback allowed by default; non-loopback requires --authorized or --scope-file)',
    '  --authorized              Explicit authorization for a non-loopback target (never overrides enclave or SSRF/metadata blocks)',
    '  --scope-file <path>       Allowlist file (JSON allowedOrigins/allowedHosts or newline host list) for non-loopback targets',
    '  --enclave                 Hard-block all live web scanning (also enforced via REDLINE_ENCLAVE=1, CREW_ENCLAVE=1, or regulated .redline.json)',
    '  --format <json|sarif|review>  Output format (default: json <= 8192 B; sarif = SARIF v2.1.0; review = [REDLINE-REVIEW])',
    '  --collector <auto|chromium|http>  Collector backend (default: auto)',
    '  --save-artifact           Write full raw evidence JSON atomically to .local/redline-web/<timestamp>.json',
    '  --out <path>              Write full JSON/SARIF artifact atomically via lib/fs-safe.js (O_NOFOLLOW)',
    '  --timeout-ms <ms>         Per-request timeout in ms (100..20000, default: 10000)',
    '  --root <dir>              Repository root for .redline.json compartment lookup (default: cwd)',
    '  -h, --help                Show this help text',
  ].join('\n'));
}

async function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[redline-web] ${err.message}`);
    process.exit(2);
  }

  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  if (!opts.url) {
    console.error('[redline-web] Missing target URL. Run with --help.');
    process.exit(2);
  }

  // Reserve 1 byte for trailing newline so stdout is strictly <= 8192 UTF-8 bytes.
  const cliMaxBytes = MAX_OUTPUT_BYTES - 1;

  try {
    const result = await runWebPrivacyScan(opts.url, {
      authorized: opts.authorized,
      scopeFile: opts.scopeFile,
      enclave: opts.enclave,
      saveArtifact: opts.saveArtifact,
      out: opts.out,
      format: opts.format,
      collector: opts.collector,
      timeoutMs: opts.timeoutMs,
      root: opts.root,
      maxBytes: cliMaxBytes,
      env: process.env,
    });

    if (opts.format === 'review') {
      let reviewText = String((result.review && result.review.text) || '');
      if (Buffer.byteLength(reviewText, 'utf8') > cliMaxBytes) {
        const suffix = '\n... (truncated to <= 8 KiB)';
        const limit = Math.max(256, cliMaxBytes - Buffer.byteLength(suffix, 'utf8'));
        while (Buffer.byteLength(reviewText, 'utf8') > limit && reviewText.length > 0) {
          reviewText = reviewText.slice(0, Math.floor(reviewText.length * 0.9));
        }
        reviewText = reviewText.trimEnd() + suffix;
      }
      console.log(reviewText);
      process.exit(result.fullResult.verdict === 'BLOCK' ? 1 : 0);
    }

    if (opts.format === 'sarif') {
      const sarifJson = JSON.stringify(result.sarif);
      if (opts.out) {
        const saved = saveArtifactFile(result.sarif, { root: opts.root, outPath: opts.out, ext: 'sarif.json' });
        const pointer = buildCompactJsonSummary(result.fullResult, {
          artifactPath: saved,
          root: opts.root,
          maxBytes: cliMaxBytes - 128,
        });
        const finalOut = enforceOutputBudget(
          { ...pointer, sarifVersion: SARIF_VERSION, sarifResultsCount: result.sarif.runs[0].results.length },
          cliMaxBytes
        );
        console.log(finalOut.json);
        process.exit(result.fullResult.verdict === 'BLOCK' ? 1 : 0);
      }
      if (Buffer.byteLength(sarifJson, 'utf8') <= cliMaxBytes) {
        console.log(sarifJson);
        process.exit(result.fullResult.verdict === 'BLOCK' ? 1 : 0);
      }
      // Oversized SARIF (> 8 KiB): write atomically to .local/redline-web/ and emit compact <= 8 KiB pointer.
      const saved = saveArtifactFile(result.sarif, { root: opts.root, ext: 'sarif.json' });
      const pointer = buildCompactJsonSummary(result.fullResult, {
        artifactPath: saved,
        root: opts.root,
        truncated: true,
        maxBytes: cliMaxBytes - 128,
      });
      const finalOut = enforceOutputBudget(
        { ...pointer, sarifVersion: SARIF_VERSION, sarifResultsCount: result.sarif.runs[0].results.length },
        cliMaxBytes
      );
      console.log(finalOut.json);
      process.exit(result.fullResult.verdict === 'BLOCK' ? 1 : 0);
    }

    // Default `--format json`
    if (opts.out && !opts.saveArtifact) {
      const saved = saveArtifactFile(result.fullResult, { root: opts.root, outPath: opts.out, ext: 'json' });
      const updated = buildCompactJsonSummary(result.fullResult, {
        artifactPath: saved,
        root: opts.root,
        maxBytes: cliMaxBytes,
      });
      console.log(JSON.stringify(updated));
    } else {
      console.log(JSON.stringify(result.summary));
    }
    process.exit(result.fullResult.verdict === 'BLOCK' ? 1 : 0);
  } catch (err) {
    const budgeted = enforceOutputBudget(
      {
        error: true,
        code: (err && err.code) || 'WEB_SCAN_ERROR',
        message: scrubString((err && err.message) || 'Web privacy scan failed', 240),
        framing: REQUIRED_FRAMING,
      },
      cliMaxBytes
    );
    console.log(budgeted.json);
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  SCANNER_NAME,
  SCANNER_VERSION,
  SARIF_VERSION,
  MAX_OUTPUT_BYTES,
  CHROMIUM_REQUIRED_ARGS,
  WEB_FENCE_SOURCE,
  normalizeHostname,
  classifyIpAddress,
  isLoopbackHost,
  isBlockedMetadataHost,
  verifyDnsRebindingGuard,
  validateTargetUrl,
  sanitizeDisplayUrl,
  tryResolvePlaywright,
  buildChromiumLaunchConfig,
  parseSetCookieHeaders,
  extractHtmlSignals,
  fenceWebText,
  collectWithHttpFallback,
  collectWithChromium,
  evaluateWebAudit,
  buildCompactJsonSummary,
  buildSarifReport,
  buildWebRedlineReview,
  runWebPrivacyScan,
  parseCliArgs,
};
