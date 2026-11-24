# RedLine Build Phase 3: Hooks Core, 13-Persona Ensemble, Ledger & Deterministic Scanners

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Implements zero-dependency Node runtime modules (lib.js, ensemble.js, ledger.js, scanner.js) with exact canonical 13-persona pipeline order, strict censorship, <4096B LF-only inbox appends, read-only VIBES interop, [CREW-PUSHBACK]/[CREW-SYNC] builders, and Zero-Noise SPDX/policy/regulatory scanners." -->

Sequential order: Phase 3 of 6 (depends on Phase 1 & Phase 2).
Architecture constraints:
- Zero external npm dependencies (Node `>=18` built-ins only: `fs`, `os`, `path`, `crypto`, `child_process`).
- Strict censorship on all Crew stores: block/strip secrets, raw URLs (`http://`, `https://`), IPv4/IPv6 addresses, email addresses, internal hostnames (`.internal`, `.corp`, `.local`, `.lan`, `.amazonaws.com`, `.svc.cluster.local`), and absolute local paths.
- Preserve atomic writes (write `.tmp` + `renameSync`) with restrictive modes (`0o700` dir, `0o600` files) for session state and local config.
- Zero-Noise CLI Law (`Crew/docs/13` §3): scanners emit summary-first digests (`<= 400–800` tokens, counts + anomalies/failures only, `"status": "no_change"` when clean) rather than dumping passing rows.

- [x] Create `hooks/lib.js` and `hooks/claude-hooks.json`:
  - `hooks/lib.js`: Shared helpers for RedLine hooks:
    - Constants: `LEVELS = ['lite', 'full', 'paranoid']`, `DEFAULT_LEVEL = 'full'`, `PERSONAS = ['julian', 'julia']`, `DEFAULT_PERSONA = 'julian'`.
    - `normalizeLevel(v)` (`ultra` → `paranoid`), `normalizePersona(v)` (`julian|jules` → `julian`, `julia` → `julia`), `personaLabel(persona)` (`Juris Jules — Julian` / `Juris Jules — Julia`).
    - `configBase(env)`, `crewConfigDir(env)` (`env.CREW_CONFIG_DIR || path.join(home, '.config', 'crew')`), `claudeDir(env)`, `telemetryDir(env)` (`~/.config/redline/telemetry`), `defaultLevel(env)` (`REDLINE_LEVEL` > `~/.config/redline/config.json` > `full`), `defaultPersona(env)` (`REDLINE_PERSONA` > config > `julian`).
    - Per-session hashed state files in `stateDir(env)` (`REDLINE_STATE_DIR` or `tmpdir/redline-<uid>`): `statePath`, `readLevel`, `writeLevel`, `recordGuardBlock`, `readGuardStats`.
    - Safe bounded stdin JSON reader `readInput(timeoutMs = 1000)` (`MAX_INPUT = 4MB`), `emitContext(event, text)`, `emitDeny(reason)`.
    - `rules(level, persona)` loading `skills/redline/SKILL.md` body so hooks and skills never drift, prefixed with `REDLINE MODE ACTIVE (<personaLabel>), level: <level>. Framing: pre-flight compliance & risk readiness (not formal legal counsel).`
    - Re-export `detectCrewEnsemble` and `formatEnsembleRules` from `./ensemble` so Pi/OpenCode adapters can import cleanly from `hooks/lib.js` (matching Founding 5 ergonomics).
  - `hooks/claude-hooks.json`: Hook wiring for `SessionStart` (`hooks/session-start.js`), `SubagentStart` (`hooks/subagent-start.js`), `UserPromptSubmit` (`hooks/prompt.js`), and `PreToolUse` (`Write|Edit|MultiEdit|NotebookEdit|Bash` → `hooks/guard.js`), each with `timeout: 10`. Confirm `hooks/hooks.json` does NOT exist.
  - *Completed:* Created `hooks/lib.js` (zero-dependency Node `>=18` helpers for levels/personas, `crewConfigDir`/`configBase`/`claudeDir`/`telemetryDir`, atomic `0o700`/`0o600` per-session hashed state & guard stats, bounded 4MB `readInput`, `emitContext`/`emitDeny`, `skills/redline/SKILL.md`-backed `rules()`, and `./ensemble` re-exports) and `hooks/claude-hooks.json` (all 4 hook events with `timeout: 10`, confirmed `hooks/hooks.json` absent); verified via isolated Node assertions.

- [x] Create `hooks/ensemble.js` for exact 13-Persona Crew Universe coexistence (`Crew/docs/11` §4.1):
  - Define the **EXACT canonical 13-persona `CREW_PIPELINE_ORDER`** array (order is mandatory to prevent Ensemble leader-election split-brain):
    ```js
    const CREW_PIPELINE_ORDER = [
      'headhoncho',
      'rainmaker',
      'propellerhead',
      'neckbeard',
      'hipster',
      'edgelord',
      'infrasmith',
      'storyteller',
      'cloutchaser',
      'userchamp',
      'redline',
      'measureup',
      'dealmaker',
    ];
    ```
  - Define `CREW_STORE_FILES` mapping all 13 persona IDs to `.<id>.json` (`.headhoncho.json` through `.dealmaker.json`).
  - Implement `detectCrewEnsemble(selfId, cwd, env)` supporting `CREW_SOLO_PERSONA=redline` override and scanning Claude (`CLAUDE_CONFIG_DIR` / `~/.claude`), Codex (`~/.codex`), Antigravity (`~/.gemini/config/plugins`), Gemini (`~/.gemini/extensions`), OpenCode (`~/.config/opencode/plugins`), Grok (`~/.grok/installed-plugins`), and repo-local `.<id>.json` stores to elect a deterministic `leaderId`.
  - Implement `formatEnsembleRules(rawRulesText, ensembleInfo)` that adapts `End every reply with ...` for domain-routed Ensemble mode and prepends `[13-Persona Crew Ensemble Active: <peers>]` only when `ensembleInfo.isEnsembleLeader === true`, preventing competing footers across installed personas.
  - *Completed:* Created `hooks/ensemble.js` locking the exact canonical 13-persona `CREW_PIPELINE_ORDER` and `CREW_STORE_FILES`, multi-harness peer discovery across Claude/Codex/Antigravity/Gemini/OpenCode/Grok/repo stores with `CREW_SOLO_PERSONA` override, and leader-gated `formatEnsembleRules` footer adaptation; verified re-export parity through `hooks/lib.js` and leader-election assertions.

- [x] Create `hooks/ledger.js` for single-owner `.redline.json`, censorship, `<4096B` LF-only inbox appends, wire envelopes, Spark path resolution & read-only VIBES interop:
  - Implement `sanitizeText`, `sanitizeStringList`, `checkRedlineJson(rawText, opts)`, and `checkCrewStoreJson(rawText, filePath)` enforcing strict censorship (no secrets, URLs, IPs, emails, internal hostnames, or absolute local paths), validating `framing === 'pre-flight-risk-readiness-not-legal-counsel'`, and for `.jsonl` files (`.rainmaker-inbox.jsonl`) enforcing valid JSON objects, LF-only (`!rawText.includes('\r')`), and `Buffer.byteLength(line, 'utf8') < 4096` per line.
  - Implement shared vs. local-only store paths (`resolveStorePath(root, env)`): `.redline.json` when `shared: true`; `~/.config/redline/projects/<repo>-<hash>.json` (`0o600`) + `.git/info/exclude` when `shared: false` (`setSharing(root, enabled, env)`).
  - Implement `readLedger(root, env)`, `writeLedger(root, data, env)`, `recordReview(root, review, env)`.
  - Implement `appendInboxEscalation(root, finding, env)`: builds a strictly censored JSONL record with `from: 'redline'`, `persona: 'Juris Jules'`, `isSafeGateFailure: true` for Domain Floor `BLOCK`/`CRITICAL` hazards, enforces **LF-only (`\n`) and `Buffer.byteLength(line, 'utf8') < 4096`** (truncating summary safely if needed so atomic POSIX append never exceeds 4096B), and appends via single `fs.appendFileSync` without touching `.rainmaker.json`.
  - Implement `formatCrewPushback({ id, severity, askChallenged, reason, recommendation, impactDelta, overrideNote })` emitting canonical `[CREW-PUSHBACK id=<id> from=redline severity=<critical|strategic|hard-block>]` (automatically marking `severity=hard-block` as non-overridable Domain Floor Lock requiring counsel waiver) and `formatCrewSync({ id, to, kind, vv, topic, impact, action })` emitting sanitized `[CREW-SYNC id=<id> from=redline ...]`.
  - Implement `readVibesSummary(root)` (**strictly read-only** reader on `.ai-audit/annotations.jsonl` and `.ai-audit/incidents/` returning `{ present, annotations, verifiedCount, incidents }` without ever creating or mutating `.ai-audit/`).
  - Implement `resolveSparkConfigPath(root)` returning `{ path, source: 'crew-spark' | 'maestro-cue-fallback' | null }` checking `.crew/sparks.yaml` first and falling back read-only to `.maestro/cue.yaml` if present.
  - Implement `readCrewPeerSummaries(root)` (scanning all 12 sibling `.<peer>.json` stores cleanly) and `formatLedgerContext(root, env, opts)` capped strictly at **`<= 800` tokens** (`Math.min(Number(env.REDLINE_CONTEXT_CHARS || 2400), 3200)` chars)—zero raw `.json` store dumps!
  - *Completed:* Created `hooks/ledger.js` implementing full strict censorship (secrets, URLs, IPv4/IPv6, emails, internal hostnames, Unix/Windows local paths), framing/compartment validation, `<4096B` LF-only `.rainmaker-inbox.jsonl` validation & atomic escalation (`appendInboxEscalation` never touching `.rainmaker.json`), `resolveStorePath`/`setSharing`/`readLedger`/`writeLedger`/`recordReview`, `[CREW-PUSHBACK]` & `[CREW-SYNC]` builders, strictly read-only `readVibesSummary`, `resolveSparkConfigPath` (`.crew/sparks.yaml` primary + `.maestro/cue.yaml` fallback), 12-peer `readCrewPeerSummaries`, and `<= 800`-token `formatLedgerContext`; verified via isolated temp git-repo Node assertions.

- [x] Create `hooks/scanner.js` with deterministic zero-dependency compliance scanners & Zero-Noise CLI mode:
  - `evaluateSpdxExpression(expr, licensePolicy)`: Parses parenthesized compound SPDX expressions with real **`AND` vs `OR`** semantics (`(MIT OR GPL-3.0-only)` → `allowed` because recipient may elect MIT; `(MIT AND GPL-3.0-only)` → `blocked` because copyleft attaches; `GPL-3.0-or-later`, `AGPL-3.0-only`, `SSPL-1.0`, `BUSL-1.1`, `Commons-Clause`, `CC-BY-NC-4.0`, `NonCommercial`, `UNLICENSED` → `blocked`; `LGPL-*`/`MPL-2.0`/`EPL-2.0` → `reviewRequired`; missing/empty/`SEE LICENSE IN ...` → `unknown`).
  - `scanLicenses(root, licensePolicy)`: Parses `package.json` + `package-lock.json` (v2/v3 `packages`), `yarn.lock`/`pnpm-lock.yaml` cues, `Cargo.toml`/`Cargo.lock`, `pyproject.toml`/`poetry.lock`, `go.mod`/`go.sum`, `models/` model-card license cues (`NonCommercial`/`RAIL-M`/`UNLICENSED`), and checks `LICENSE`/`NOTICE`/`THIRD_PARTY_LICENSES` attribution presence when `Apache-2.0` or `BSD-*` packages are detected.
  - `scanPolicyCodeParity(root)`: Walks non-test source files (skipping `node_modules/`, `.git/`, `test/`, `tests/`, `__tests__/`, `dist/`, `build/` by default unless `includeTests: true`) for telemetry/analytics/crash/payment/AI SDK imports & calls (`posthog`, `segment`, `mixpanel`, `sentry`, `amplitude`, `gtag`, `google-analytics`, `fbq`, `datadog`, `openai`, `@anthropic-ai`, `@google/genai`, `stripe`, `document.cookie`, `set-cookie`, `navigator.geolocation`, `x-forwarded-for`), and cross-checks against policy docs (`PRIVACY.md`, `PRIVACY_POLICY.md`, `TERMS.md`, `TERMS_OF_SERVICE.md`, `docs/privacy*.md`, `DATA_SAFETY.md`, `PrivacyInfo.xcprivacy`) to flag undisclosed subprocessors or silent telemetry drift.
  - `scanRegulatoryAndPlatform(root)`: Runs deterministic pre-flight heuristics for GDPR/CCPA rights (flagging soft-delete-only `deleted_at` without hard-delete/anonymize cascade, missing deletion/export routes when user auth/account models exist, missing opt-in consent checks before analytics init, retention TTL cues, COPPA/minors cues) and platform rules (Stripe raw PAN/CVV logging, missing `constructEvent` webhook signature verification, subscription renewal/cancellation disclosures, App Store 5.1.1(v) account-deletion parity, AI-generated content disclosure cues).
  - `formatScanDigest(scanResults)` (Zero-Noise CLI Law: summary counts + failing/warning deltas only, `"status": "no_change"` when clean, capped `<= 2400` chars / `<= 800` tokens) and `buildRedlineReview({ id, scope, licenseReport, policyReport, regulatoryReport, counselEscalations })` emitting deterministic `[REDLINE-REVIEW ... framing=pre-flight-not-legal-counsel]` (plus optional `[CREW-PUSHBACK id=... from=redline severity=hard-block]` when `verdict === 'BLOCK'`) and the mandatory 3-line Juris Jules footer.
  - Support CLI invocation (`node hooks/scanner.js [--format digest|json] [--root <dir>]`) so Crew Spark (`✦`) pre-filters can run with 0 LLM tokens.
  - Verify all 4 modules (`lib.js`, `ensemble.js`, `ledger.js`, `scanner.js`) load cleanly with `node -e "require('./hooks/lib'); require('./hooks/ensemble'); require('./hooks/ledger'); require('./hooks/scanner'); console.log('OK')"`.
  - *Completed:* Created `hooks/scanner.js` with recursive-descent compound SPDX `AND`/`OR`/`WITH` evaluation, multi-ecosystem lockfile/model-card & `NOTICE`/`THIRD_PARTY_LICENSES` attribution scanning (`scanLicenses`), non-test policy-vs-code telemetry/SDK parity & contradiction scanning (`scanPolicyCodeParity`), GDPR/CCPA/COPPA/App Store/Stripe/AI pre-flight heuristics (`scanRegulatoryAndPlatform`), Zero-Noise `<= 2400`-char `formatScanDigest` (`"status": "no_change"` on clean repos), canonical `[REDLINE-REVIEW]` + `[CREW-PUSHBACK]` + 3-line footer builder (`buildRedlineReview`), and zero-token CLI mode (`--format digest|json|review --root <dir>`); verified all 4 Phase 3 modules load cleanly and pass comprehensive assertions.
