# RedLine Build Phase 3: Hooks Core, 13-Persona Ensemble, Ledger & Deterministic Scanners

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Implements zero-dependency Node runtime modules (lib.js, ensemble.js, ledger.js, scanner.js) with strict censorship, SPDX license evaluation, telemetry-vs-policy parity scanning, and multi-peer coexistence." -->

Sequential order: Phase 3 of 6 (depends on Phase 1 & Phase 2).
Architecture constraints:
- Zero external npm dependencies (Node `>=18` built-ins only: `fs`, `os`, `path`, `crypto`, `child_process`).
- Strict censorship on all Crew stores: block/strip secrets, raw URLs (`http://`, `https://`), IPv4/IPv6 addresses, email addresses, internal hostnames (`.internal`, `.corp`, `.local`, `.lan`, `.amazonaws.com`, `.svc.cluster.local`), and absolute local paths (`/Users/...`, `/home/...`, `C:\...`).
- Preserve atomic writes (write `.tmp` + `renameSync`) with restrictive modes (`0o700` dir, `0o600` files) for session state and local config.

- [ ] Create `hooks/lib.js` and `hooks/claude-hooks.json`:
  - `hooks/lib.js`: Shared helpers for RedLine hooks:
    - Constants: `LEVELS = ['lite', 'full', 'paranoid']`, `DEFAULT_LEVEL = 'full'`, `PERSONAS = ['julian', 'julia']`, `DEFAULT_PERSONA = 'julian'`.
    - `normalizeLevel(v)` (`ultra` → `paranoid`), `normalizePersona(v)` (`julian|jules` → `julian`, `julia` → `julia`), `personaLabel(persona)` (`Juris Jules — Julian` / `Juris Jules — Julia`).
    - `configBase(env)`, `claudeDir(env)`, `telemetryDir(env)` (`~/.config/redline/telemetry`), `defaultLevel(env)` (`REDLINE_LEVEL` > `~/.config/redline/config.json` > `full`), `defaultPersona(env)` (`REDLINE_PERSONA` > config > `julian`).
    - Per-session hashed state files in `stateDir(env)` (`REDLINE_STATE_DIR` or `tmpdir/redline-<uid>`): `statePath`, `readLevel`, `writeLevel`, `recordGuardBlock`, `readGuardStats`.
    - Safe bounded stdin JSON reader `readInput(timeoutMs = 1000)` (`MAX_INPUT = 4MB`), `emitContext(event, text)`, `emitDeny(reason)`.
    - `rules(level, persona)` loading `skills/redline/SKILL.md` body so hooks and skills never drift, prefixed with `REDLINE MODE ACTIVE (<personaLabel>), level: <level>. Framing: pre-flight compliance & risk readiness (not formal legal counsel).`
  - `hooks/claude-hooks.json`: Hook wiring for `SessionStart` (`hooks/session-start.js`), `SubagentStart` (`hooks/subagent-start.js`), `UserPromptSubmit` (`hooks/prompt.js`), and `PreToolUse` (`Write|Edit|MultiEdit|NotebookEdit|Bash` → `hooks/guard.js`), each with `timeout: 10`. Confirm `hooks/hooks.json` does NOT exist.

- [ ] Create `hooks/ensemble.js` for 13-Persona Crew Universe coexistence:
  - Define `CREW_PIPELINE_ORDER` covering all 13 locked Universal personas:
    `['headhoncho', 'rainmaker', 'propellerhead', 'neckbeard', 'hipster', 'edgelord', 'infrasmith', 'redline', 'userchamp', 'storyteller', 'cloutchaser', 'measureup', 'dealmaker']`.
  - Define `CREW_STORE_FILES` mapping each persona ID to `.<id>.json`.
  - Implement `detectCrewEnsemble(selfId, cwd, env)` supporting `CREW_SOLO_PERSONA=redline` override and scanning Claude, Codex, Antigravity/Gemini, OpenCode, Grok install dirs plus repo-local `.<id>.json` stores to elect a deterministic `leaderId`.
  - Implement `formatEnsembleRules(rawRulesText, ensembleInfo)` that adapts `End every reply with ...` for domain-routed Ensemble mode so multiple installed Crew personas never emit competing footers on one reply.

- [ ] Create `hooks/ledger.js` for single-owner `.redline.json` management, censorship, and Crew interop:
  - Implement `sanitizeText`, `sanitizeStringList`, `checkRedlineJson(rawText, opts)`, and `checkCrewStoreJson(rawText, filePath)` enforcing strict censorship (no secrets, URLs, IPs, emails, internal hostnames, or absolute local paths) AND verifying `framing === 'pre-flight-risk-readiness-not-legal-counsel'` (blocking claims of formal legal counsel or certification).
  - Implement shared vs. local-only store paths (`resolveStorePath(root, env)`): `.redline.json` when `shared: true`; `~/.config/redline/projects/<repo>-<hash>.json` + `.git/info/exclude` when `shared: false` (`setSharing(root, enabled, env)`).
  - Implement `readLedger(root, env)`, `writeLedger(root, data, env)`, `recordReview(root, review, env)`, `appendInboxEscalation(root, finding, env)` (appends sanitized JSONL line to `.rainmaker-inbox.jsonl` with `from: 'redline'`, `isSafeGateFailure: true` for `BLOCK` / `CRITICAL` items, without touching `.rainmaker.json`), `readCrewPeerSummaries(root, env)`, and `formatLedgerContext(root, env, opts)` capped cleanly at `<= 800` tokens (`REDLINE_CONTEXT_CHARS || 2400` chars).

- [ ] Create `hooks/scanner.js` with deterministic zero-dependency compliance scanners:
  - `scanLicenses(root, licensePolicy)`: Parses `package.json` + `package-lock.json` (v2/v3 `packages`), `Cargo.toml`/`Cargo.lock`, `pyproject.toml`, and `LICENSE`/`NOTICE` presence; evaluates compound SPDX expressions (`MIT OR Apache-2.0`, `GPL-3.0-only`, `AGPL-3.0-or-later`, `SSPL-1.0`, `BUSL-1.1`, `UNLICENSED`); classifies findings into `blocked`, `reviewRequired`, `allowed`, `unknown`, and checks whether required attribution files exist.
  - `scanPolicyCodeParity(root)`: Scans source files for known telemetry/analytics/crash/payment/AI SDK imports and trackers (e.g., PostHog, Segment, Mixpanel, Sentry, Amplitude, Google Analytics, Meta Pixel, OpenAI/Anthropic/Gemini SDKs, Stripe SDK, `document.cookie`, `localStorage`, IP/geolocation capture) and cross-checks against policy docs (`PRIVACY.md`, `TERMS.md`, `docs/privacy*.md`, `privacy-policy.*`) to flag undisclosed subprocessors or silent telemetry drift.
  - `scanRegulatoryAndPlatform(root)`: Runs deterministic pre-flight heuristics for GDPR/CCPA rights (presence of deletion/export routes/handlers vs. user-data models, opt-in consent checks before analytics init, retention TTL config) and platform-policy flags (Stripe raw card-number field checks, subscription cancellation/pricing disclosures, App Store account-deletion parity when auth/signup exists, AI-generated content disclosure cues).
  - `buildRedlineReview({ id, scope, licenseReport, policyReport, regulatoryReport, counselEscalations })`: Computes deterministic gate statuses (`PASS | WARN | FAIL`), overall verdict (`CLEAR | HOLD | BLOCK`), risk level (`LOW | MED | HIGH | CRITICAL`), and formats the canonical `[REDLINE-REVIEW ...]` wire block with mandatory pre-flight disclaimer and 3-line Juris Jules footer.
  - Verify all 4 modules (`lib.js`, `ensemble.js`, `ledger.js`, `scanner.js`) load cleanly with `node -e "require('./hooks/lib'); require('./hooks/ensemble'); require('./hooks/ledger'); require('./hooks/scanner'); console.log('OK')"`.
