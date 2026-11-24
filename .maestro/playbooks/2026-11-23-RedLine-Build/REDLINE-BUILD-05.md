# RedLine Build Phase 5: PreToolUse Guard, Interactive Command Router & Lifecycle Hooks

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Implements security-critical PreToolUse compliance guard (.ai-audit/.crew.json write-protection, single-owner store enforcement, unified memory anti-poisoning & enclave wall, secret/overclaim/viral-license blocks) and SessionStart/SubagentStart/UserPromptSubmit hooks." -->

Sequential order: Phase 5 of 6 (depends on Phase 3 & Phase 4).

- [x] Create `hooks/guard.js` (`PreToolUse` compliance, single-owner & anti-tampering guard):
  - In `full` and `paranoid` modes, block:
    1. **Immutable VIBES `.ai-audit/` AND `.crew.json` write-protection:**
       - Block all `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and `Bash` (`rm`/`mv`/`cp`/`sed -i`/`>`/`tee`/`truncate`/etc.) mutations targeting `.ai-audit/` immutable artifacts (`manifest.json`, `annotations.jsonl`, `audit.db*`, `.session_state.json`, `blobs/`, `attestations/`, `incidents/`, `evidence/`, `wal/`) OR `.crew.json`, normalizing posix paths first to defeat `..` path traversal (e.g., `sub/../.crew.json`, `sub/../.ai-audit/manifest.json`).
    2. **Hardcoded secrets & live payment/cloud keys:**
       - Private keys, AWS, GitHub, Slack, Stripe `sk_live_`/`rk_live_`, Google, Anthropic, OpenAI, npm tokens; plus generic credential literals in `paranoid` (skipping obvious placeholders).
    3. **Single-Owner `.redline.json` enforcement, censorship, compartment wall & anti-poisoning:**
       - Block writes to `.redline.json` when `REDLINE_ROLE=worker` OR (`CREW_ACTIVE_PERSONA` is set and `!== 'redline'`), directing non-owners to `.rainmaker-inbox.jsonl`.
       - Validate `.redline.json` writes via `checkRedlineJson` (blocking secrets, URLs, IPs, emails, internal hostnames, absolute local paths, and missing `pre-flight-risk-readiness-not-legal-counsel` framing).
       - Enforce the **Hard Compliance Compartment Wall** (block writing regulated `CUI`/`ITAR`/`PHI`/`PAN` markers into a `commercial` `.redline.json` or setting `allowGlobalExport: true` on `cmmc`/`finsec`/`hipaa` compartments).
    4. **All 12 sibling `.<peer>.json` stores & `.rainmaker-inbox.jsonl` protection:**
       - Cover all 12 sibling stores (`.headhoncho.json`, `.rainmaker.json`, `.propellerhead.json`, `.neckbeard.json`, `.hipster.json`, `.edgelord.json`, `.infrasmith.json`, `.storyteller.json`, `.cloutchaser.json`, `.userchamp.json`, `.measureup.json`, `.dealmaker.json`):
         - Block writes to any sibling `.<peer>.json` store whenever `CREW_ACTIVE_PERSONA === 'redline'` (enforcing single-owner isolation without falsely blocking peer plugins during Ensemble Mode).
         - Enforce strict censorship (`checkCrewStoreJson`) on sibling store writes and enforce censorship + valid JSONL + `< 4096` bytes per line + LF-only (`!text.includes('\r')`) on `.rainmaker-inbox.jsonl`.
    5. **Unified `$CREW_CONFIG_DIR` Memory Write Authority & Enclave Wall guard:**
       - When writing/editing files under `$CREW_CONFIG_DIR/memory/agents/redline/` (or `.config/crew/memory/agents/redline/`):
         - Block any write to `preferences.jsonl` or `learned-skills/` containing untrusted tags (`<untrusted_external_human_data`, `<untrusted_event_data`, `<untrusted_cross_effort_data`, `untrusted_data="true"`).
         - Block any write containing regulated markers (`CUI`, `ITAR`, `PHI`, `PAN/CVV`, `SSN`) into commercial `memory/` paths (must route into `enclaves/<enclave-id>/`).
    6. **Formal Legal Counsel / Certification Overclaim Guard:**
       - Block writing claims such as `"certified GDPR compliant"`, `"certified HIPAA compliant"`, `"legally certified"`, `"formal legal opinion"`, `"attorney-client privileged advice"`, or `"regulatory certification"` inside `.redline.json` or generated `[REDLINE-REVIEW]` artifacts.
  - In `paranoid` mode (or when `REDLINE_STRICT_LICENSES=1`), additionally block:
    - Adding unapproved viral copyleft licenses (`AGPL-3.0`, `GPL-3.0`, `SSPL-1.0`) directly into `package.json` or `.redline.json` `allowedSpdx` without an explicit `reviewOverride`, plus unsafe shell/TLS bypasses (`curl|sh`, `rejectUnauthorized: false`, `chmod 777`, `git commit --no-verify`).
  - Record guard blocks via `recordGuardBlock` and emit standard `emitDeny(reason)`. Respect `REDLINE_GUARD=0` escape hatch.
  - *Completed:* Created `hooks/guard.js` enforcing read-only `.ai-audit/` VIBES & `.crew.json` protection (POSIX `..` traversal normalization across file tools and Bash commands/redirections/inline scripts), hardcoded secrets & paranoid generic credential blocks, single-owner `.redline.json` and 12 sibling `.<peer>.json` isolation/censorship, `.rainmaker-inbox.jsonl` `<4096B` LF-only validation, `$CREW_CONFIG_DIR` Memory Write Authority & Hard Compliance Compartment Wall, affirmative legal-counsel/certification overclaim blocks, paranoid/`REDLINE_STRICT_LICENSES=1` viral copyleft & unsafe shell/TLS checks, `recordGuardBlock`, `emitDeny`, and `REDLINE_GUARD=0`; verified via isolated assertion suite and piped stdin E2E test.

- [x] Create `hooks/prompt.js` (`UserPromptSubmit` interactive router):
  - Parse slash/trigger invocations (`/redline`, `/jules`, `/julian`, `/julia`, `$redline`, `@redline`, `/redline-memory`) supporting:
    - Levels: `lite`, `full`, `paranoid`, `off` (persists per-session via `writeLevel`).
    - Personas: `persona julian`, `persona julia` (persists in `.redline.json` when present and emits confirmation).
    - Live deterministic Zero-Noise scans: `/redline license` (`scanLicenses`), `/redline policy` (`scanPolicyCodeParity`), `/redline regulatory` (`scanRegulatoryAndPlatform`), `/redline review` (full scan emitting `[REDLINE-REVIEW]` + `[CREW-PUSHBACK]` when `BLOCK`).
    - Unified `$CREW_CONFIG_DIR` 3-Tier Memory Inspector: `/redline memory [inspect|list|pin <id>|unpin <id>|edit <id> <text>|forget <id>|reset]` (delegates to `hooks/memory.js`, respecting active `.redline.json` compartment/enclave scope).
    - Crew & Sharing: `/redline crew` (displays active 13-persona Crew peers in canonical `CREW_PIPELINE_ORDER`), `/redline share on`, `/redline share off`.
    - Status / Help: `/redline status` (shows active level, persona, compartment/enclave posture, guard block count, `$CREW_CONFIG_DIR` memory bucket counts, read-only VIBES `.ai-audit/` provenance counts, Crew Spark config status via `resolveSparkConfigPath`, and pre-flight framing reminder).
  - Never crash on malformed user input; exit cleanly in `< 50ms`.
  - *Completed:* Created `hooks/prompt.js` handling `/redline`, `/jules`, `/julian`, `/julia`, `$redline`, `@redline`, and `/redline-memory` invocations with session-persisted levels (`lite|full|paranoid|off`), alter-ego persona switching (`julian|julia` persisted to `.redline.json` when present), live Zero-Noise scans (`license`, `policy`, `regulatory`, `review` emitting `[REDLINE-REVIEW]` + `[CREW-PUSHBACK]` on `BLOCK`), compartment-scoped `$CREW_CONFIG_DIR` 3-Tier Memory Inspector (`inspect|list|pin|unpin|edit|forget|reset`), 13-persona `crew` ensemble summary, `share on|off`, and `status`/`help` (guard stats, memory counts, read-only VIBES `.ai-audit/` provenance, Crew Spark config status, and pre-flight framing); verified via isolated assertion suite and piped stdin E2E tests (<1ms routing).

- [x] Create `hooks/session-start.js` and `hooks/subagent-start.js`:
  - `hooks/session-start.js`: Reads `session_id`, persists level, loads `.redline.json`, resolves persona and active `compartment` (`commercial` vs regulated `enclaveId`), detects 13-persona ensemble via `detectCrewEnsemble('redline', cwd, process.env)`, formats rules via `formatEnsembleRules`, appends compact `.redline.json` digest (`formatLedgerContext` strictly `<= 800` tokens) + deviation-driven Tier 1–3 memory digest (`selectRelevantMemories` capped strictly at `<= 1,500` tokens default / `<= 2,500` max, never dumping raw `.json` files), emits Crew Peers summary only when `isEnsembleLeader === true`, and calls `emitContext('SessionStart', text)`.
  - `hooks/subagent-start.js`: Honors `REDLINE_SUBAGENTS=0`; injects compact RedLine ruleset, active compartment wall posture, license blocklist, compact store digest (`<= 800` tokens), and deviation-driven top-K memories (`<= 1,500` tokens) into spawned child subagents so worker agents respect RedLine's compliance floor and never bypass policy/license gates.
  - Verify all four hook entrypoints (`session-start.js`, `subagent-start.js`, `prompt.js`, and `guard.js`) execute cleanly via piped mock stdin JSON payloads with exit code 0.
  - *Completed:* Created `hooks/session-start.js` (per-session level persistence, `.redline.json` persona & compartment resolution, 13-persona `detectCrewEnsemble`/`formatEnsembleRules` leader-gated Crew Peers summary, compact `<=800`-token store digest via `formatLedgerContext`, and deviation-driven Tier 1–3 memory digest capped at `<=1,500` tok default / `<=2,500` tok max via `selectRelevantMemories`) and `hooks/subagent-start.js` (`REDLINE_SUBAGENTS=0` toggle, compact RedLine compliance floor, active compartment wall posture, blocked SPDX list, compact store digest, and `<=1,500`-token memory injection); verified all four hook entrypoints (`session-start.js`, `subagent-start.js`, `prompt.js`, `guard.js`) exit 0 on piped mock stdin JSON payloads and pass ESM adapter interop checks.
