# RedLine Build Phase 5: PreToolUse Guard, Interactive Command Router & Lifecycle Hooks

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Implements security-critical PreToolUse compliance guard (secret/VIBES/store/compartment/poisoning/legal-overclaim/viral-license blocks) and SessionStart/SubagentStart/UserPromptSubmit hooks." -->

Sequential order: Phase 5 of 6 (depends on Phase 3 & Phase 4).

- [ ] Create `hooks/guard.js` (`PreToolUse` compliance & anti-tampering guard):
  - In `full` and `paranoid` modes, block:
    1. **Immutable VIBES `.ai-audit/` tampering** (both file tools and `Bash` shell commands, normalizing posix paths against `..` traversal).
    2. **Hardcoded secrets & live payment/cloud keys** (private keys, AWS, GitHub, Slack, Stripe `sk_live_`/`rk_live_`, Google, Anthropic, OpenAI, npm tokens; plus generic credential literals in `paranoid`).
    3. **Single-Owner `.redline.json` protection & censorship:**
       - Block writes when `REDLINE_ROLE=worker` (direct workers to `.rainmaker-inbox.jsonl` instead).
       - Validate `.redline.json` writes via `checkRedlineJson` (blocking URLs, IPs, emails, internal hostnames, local absolute paths, secrets, and missing `pre-flight-risk-readiness-not-legal-counsel` framing).
       - Enforce the **Hard Compliance Compartment Wall** (block writing regulated `cmmc`/`finsec`/`hipaa` markers into commercial stores or enabling `allowGlobalExport: true` on regulated compartments).
       - Enforce the **Anti-Memory-Poisoning Gate** (block writes to `.redline.json` containing `<untrusted_external_human_data`, `<untrusted_event_data`, or `<untrusted_cross_effort_data>` inside `memory.preferences` or `memory.learnedSkills`).
    4. **Sibling Crew store & `.rainmaker-inbox.jsonl` censorship** (`checkCrewStoreJson`).
    5. **Formal Legal Counsel / Certification Overclaim Guard:** Block writing claims such as `"certified GDPR compliant"`, `"legally certified"`, `"formal legal opinion"`, or `"attorney-client privileged advice"` inside `.redline.json` or generated `[REDLINE-REVIEW]` artifacts.
  - In `paranoid` mode (or when `REDLINE_STRICT_LICENSES=1`), additionally block:
    - Adding unapproved viral copyleft licenses (`AGPL-3.0`, `GPL-3.0`, `SSPL-1.0`) directly into `package.json` or `.redline.json` `allowedSpdx` without an explicit `reviewOverride`, plus unsafe shell/TLS bypasses (`curl|sh`, `rejectUnauthorized: false`, `chmod 777`, `git commit --no-verify`).
  - Record guard blocks via `recordGuardBlock` and emit standard `emitDeny(reason)`. Respect `REDLINE_GUARD=0` escape hatch.

- [ ] Create `hooks/prompt.js` (`UserPromptSubmit` interactive router):
  - Parse slash/trigger invocations (`/redline`, `/jules`, `/julian`, `/julia`, `$redline`, `@redline`) supporting:
    - Levels: `lite`, `full`, `paranoid`, `off` (persists per-session via `writeLevel`).
    - Personas: `persona julian`, `persona julia` (persists in `.redline.json` when present and emits confirmation).
    - Live deterministic scans: `/redline license` (runs `scanLicenses`), `/redline policy` (runs `scanPolicyCodeParity`), `/redline regulatory` (runs `scanRegulatoryAndPlatform`), `/redline review` (runs full scan and emits `[REDLINE-REVIEW]`).
    - 3-Tier Memory controls: `/redline memory [list|pin <id>|unpin <id>|forget <id>|reset]` (delegates to `hooks/memory.js` and persists cleanly to `.redline.json`).
    - Crew & Sharing: `/redline crew` (displays active 13-persona Crew peers), `/redline share on`, `/redline share off`.
    - Status / Help: `/redline status` (shows active level, persona, compartment tier, guard block count, memory bucket counts, and pre-flight framing reminder).
  - Never crash on malformed user input; exit cleanly in `< 50ms`.

- [ ] Create `hooks/session-start.js` and `hooks/subagent-start.js`:
  - `hooks/session-start.js`: Reads `session_id`, persists level, loads `.redline.json`, resolves persona, detects 13-persona ensemble via `detectCrewEnsemble('redline', cwd, process.env)`, formats rules via `formatEnsembleRules`, appends compact `.redline.json` digest (`formatLedgerContext` `<= 800` tok) + deviation-driven Tier 1/3 memory digest (`selectRelevantMemories` capped cleanly), emits Crew Peers summary only when `isEnsembleLeader === true`, and calls `emitContext('SessionStart', text)`.
  - `hooks/subagent-start.js`: Honors `REDLINE_SUBAGENTS=0`; injects compact RedLine ruleset, active compartment wall posture, license blocklist, and top relevant memories into spawned child subagents so worker agents respect RedLine's compliance floor and never bypass policy/license gates.
  - Verify all three hook entrypoints (`session-start.js`, `subagent-start.js`, `prompt.js`, and `guard.js`) execute cleanly via piped mock stdin JSON payloads with exit code 0.
