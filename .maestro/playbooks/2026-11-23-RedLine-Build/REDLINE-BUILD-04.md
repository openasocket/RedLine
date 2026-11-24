# RedLine Build Phase 4: Unified `$CREW_CONFIG_DIR` 3-Tier Memory & Crew Spark (`✦`) Templates

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Implements the canonical $CREW_CONFIG_DIR 3-Tier Memory engine (JSONL envelope, enclave compartment walls, Memory Write Authority anti-poisoning gate, GRPO passive signals, deviation-driven token-bounded injection, and inspect/pin/edit/forget/reset controls) plus Crew Spark templates." -->

Sequential order: Phase 4 of 6 (depends on Phase 3 `hooks/lib.js` and `hooks/ledger.js`).
Specification authority: `CREW_PROTOCOL.md` §4 & `Crew/docs/11-CREW-EXPANSION-ROSTER-AND-MEMORY-SPEC.md` §4.3.
Canonical Storage Layout (`$CREW_CONFIG_DIR` defaults to `~/.config/crew`; overridable via `CREW_CONFIG_DIR`; NEVER invent divergent per-persona memory paths outside `$CREW_CONFIG_DIR`):
- Commercial scope:
  - `$CREW_CONFIG_DIR/memory/agents/redline/preferences.jsonl` (max 24)
  - `$CREW_CONFIG_DIR/memory/agents/redline/insights.jsonl` (max 32)
  - `$CREW_CONFIG_DIR/memory/agents/redline/learned-skills/<slug>.md` (max 16)
  - `$CREW_CONFIG_DIR/memory/agents/redline/dead-ends.jsonl` (max 24)
  - `$CREW_CONFIG_DIR/memory/teams/<team-slug>/canon-truth.json` & `causal-graph.jsonl`
  - `$CREW_CONFIG_DIR/memory/grpo-signals.jsonl`
- Regulated Enclave scope (`cmmc`, `finsec`, `hipaa` — Hard Compliance Compartment Wall):
  - `$CREW_CONFIG_DIR/enclaves/<enclave-id>/memory/agents/redline/{preferences.jsonl,insights.jsonl,learned-skills/<slug>.md,dead-ends.jsonl}`
  - `$CREW_CONFIG_DIR/enclaves/<enclave-id>/team-memory/{canon-truth.json,causal-graph.jsonl}`
  - `$CREW_CONFIG_DIR/enclaves/<enclave-id>/grpo-signals.jsonl`

- [x] Create `hooks/memory.js` implementing canonical `$CREW_CONFIG_DIR` Tier 1 & Tier 2 storage, Unified JSONL Record Envelope, and Human Inspector controls:
  - Implement safe path resolvers (`resolveMemoryPaths({ scope, enclaveId, teamSlug, env })`) validating `<enclave-id>`, `<team-slug>`, and learned-skill `<slug>` against `SAFE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/` to block `..` path traversal.
  - Enforce the **Unified JSONL Record Envelope** (`< 4096` bytes UTF-8 per line, LF-only `\n`, censored via `sanitizeText`):
    `{ id, personaId: 'redline', bucket, scope, trustTier, classification, confidence, grpoScore, supersedes, createdAtIso, lastConfirmedIso, summary, tags }` plus bucket-specific metadata (`key`/`value`/`pinned`/`staleAfterDays` for `preferences`; `context`/`hypothesis`/`action`/`verifiedOutcome` for `insights`; `signature`/`failure`/`avoidance`/`occurrences` for `dead-ends`). Store `learned-skills` as human-editable Markdown files (`learned-skills/<slug>.md`) with compact YAML frontmatter containing the same canonical metadata fields.
  - Enforce hard bucket caps (`MAX_PREFERENCES = 24`, `MAX_INSIGHTS = 32`, `MAX_LEARNED_SKILLS = 16`, `MAX_DEAD_ENDS = 24`), anti-rut staleness decay (`applyStalenessDecay` lowering unpinned stale preference confidence without touching `pinned: true`), `HYPERAGENT` `supersedes` resolution, and `INV-15` dead-end deduplication by `signature`.
  - Support Tier 2 Team Shared Memory read/write (`readTeamCanon`, `writeTeamCanon`, `appendCausalGraphEdge` `<4096B` LF-only) scoped to `memory/teams/<team-slug>/` (commercial) or `enclaves/<enclave-id>/team-memory/` (regulated).
  - Implement transparent human Inspector controls across all 4 buckets (including `learned-skills/<slug>.md`): **`inspectMemories`** (plus `listMemories` alias), **`pinMemory`**, **`editMemory`**, **`forgetMemory`**, and **`resetMemory({ keepPinned })`**.
  - *Completed:* Created `hooks/memory.js` with canonical `$CREW_CONFIG_DIR` commercial/regulated path resolution (`SAFE_SLUG_RE` traversal guards), `<4096B` LF-only censored Unified JSONL Record Envelope + YAML-frontmatter Markdown `learned-skills/<slug>.md`, hard bucket caps (`24/32/16/24`), anti-rut `applyStalenessDecay` (preserving `pinned: true`), `HYPERAGENT` `supersedes` resolution, `INV-15` dead-end signature deduplication, Tier 2 `readTeamCanon`/`writeTeamCanon`/`readCausalGraph`/`appendCausalGraphEdge`, and Inspector controls (`inspectMemories`/`listMemories`, `pinMemory`, `editMemory`, `forgetMemory`, `resetMemory`); verified in isolated temp `CREW_CONFIG_DIR`.

- [x] Implement Tier 2 Hard Compliance Compartment Wall (`INV-DC-10`) and Tier 3 Memory Write Authority (Anti-Memory-Poisoning Gate) in `hooks/memory.js`:
  - **Hard Compliance Compartment Wall (`validateCompartmentTransfer(record, targetScope)` & `containsRegulatedMarkers(text)`):**
    - Regulated compartment tiers: `REGULATED_TIERS = new Set(['cmmc', 'finsec', 'hipaa'])`.
    - Scan text/payloads for regulated markers (CUI/ITAR markings, PCI PAN/CVV sequences including 13–19 digit card patterns, HIPAA Safe-Harbor PHI markers, SSN patterns).
    - Strictly block writing, exporting, syncing, or promoting any regulated memory (or any payload containing regulated markers) into commercial `$CREW_CONFIG_DIR/memory/...` or global `$CREW_CONFIG_DIR/memory/grpo-signals.jsonl`. Return `{ allowed: false, code: 'COMPARTMENT_WALL_BLOCKED', reason }` and never silently downgrade `classification`/`scope`.
  - **Memory Write Authority / Anti-Memory-Poisoning Gate (`validateMemoryWrite(bucket, payload, writeContext)`):**
    - Detect untrusted envelope tags (`<untrusted_external_human_data`, `<untrusted_event_data`, `<untrusted_cross_effort_data`, `untrusted_data="true"`) OR `writeContext.trustTier === 'untrusted'` OR `writeContext.source` in `['untrusted', 'external-human', 'webhook', 'cross-effort', 'spark-event']`.
    - Hard-block any direct mutation to `preferences` (`preferences.jsonl`) or `learned-skills` (`learned-skills/<slug>.md`) originating from untrusted payloads (`{ allowed: false, code: 'MEMORY_POISONING_BLOCKED', reason }`).
    - Enforce this gate inside every write/edit entrypoint in `hooks/memory.js` so callers cannot bypass it.
  - *Completed:* Implemented `findRegulatedMarkers`, `containsRegulatedMarkers` (CUI/ITAR, 13–19 digit PCI PAN/CVV, HIPAA Safe-Harbor PHI, SSN), `validateCompartmentTransfer` (`COMPARTMENT_WALL_BLOCKED` with zero classification/scope downgrade and cross-enclave blocking), `hasUntrustedMarkers`, and `validateMemoryWrite` (`MEMORY_POISONING_BLOCKED` for untrusted envelope tags, `trustTier: 'untrusted'`, and untrusted sources across `preferences` and `learned-skills`), wired into every write/edit/pin entrypoint in `hooks/memory.js`; verified via isolated Node assertions.

- [x] Implement Tier 3 Training-Free GRPO Passive Scoring (`grpo-signals.jsonl`) and Deviation-Driven Token-Bounded Injection in `hooks/memory.js`:
  - `recordGrpoSignal({ memoryId, signal, outcomeSummary, scope, enclaveId, env })`: Maps objective signals (`vv_accepted: +0.15`, `rejection_prevented: +0.20`, `license_ci_pass: +0.10`, `user_pinned: +0.15`, `user_reverted_or_edited: -0.15`, `false_positive: -0.20`, `compliance_miss: -0.35`), updates the target memory's `grpoScore` clamped to `[0.0, 1.0]`, and appends a censored `< 4096`B LF-only signal record to `$CREW_CONFIG_DIR/memory/grpo-signals.jsonl` (commercial) OR `$CREW_CONFIG_DIR/enclaves/<enclave-id>/grpo-signals.jsonl` (regulated — zero export to global pool!).
  - `selectRelevantMemories({ taskText, files, domain, scope, enclaveId, teamSlug, maxTokens = 1500, env })`: Reads only from the authorized scope (`commercial` OR matching `enclaveId`), scores active entries by domain/keyword/file-signature match + `grpoScore` + `pinned` boost + recency, excludes superseded insights and stale zero-confidence items, and packs a compact Markdown digest guaranteed strictly `<= Math.min(maxTokens, 2500) * 4` chars (default `<= 1,500` tokens, hard ceiling `2,500` tokens)—never dumping raw JSON stores!
  - *Completed:* Added `GRPO_SIGNAL_DELTAS`, `readGrpoSignals`, `recordGrpoSignal` (with `[0.0, 1.0]` clamping, `<4096B` LF-only censored JSONL appends, and strict regulated-enclave isolation zeroing global pool export), and `selectRelevantMemories` / `selectRelevantMemoriesDetailed` (authorized-scope-only reads, domain/keyword/file/GRPO/pinned/recency scoring, superseded/stale exclusion, and compact Markdown packing capped strictly at `<= Math.min(maxTokens, 2500) * 4` chars) in `hooks/memory.js`; verified via isolated Node assertions.

- [ ] Create starter **Crew Spark (`✦`)** automation template in `templates/sparks.yaml`:
  - Define a clean, valid `.crew/sparks.yaml` template (canonical `{{SPARK_*}}` variables, `pipeline_name: "redline-preflight-shield"`, with a short header comment noting `.crew/sparks.yaml` is primary and `.maestro/cue.yaml` is read-fallback compatible—never branding Crew's system as "Crew Cue") containing 3 ready-to-use RedLine automations:
    1. `redline-lockfile-license-watch` (`file.changed` watching `package-lock.json`, `Cargo.lock`, `go.sum`, `poetry.lock`, `pnpm-lock.yaml` → Zero-Token pre-filter `node hooks/scanner.js --format digest`, escalating to `/redline-license` only on findings).
    2. `redline-pr-policy-review` (`github.pull_request` with `<untrusted_event_data untrusted_data="true">` shielding → `/redline-review` pre-flight check emitting `[REDLINE-REVIEW]` & `[CREW-PUSHBACK]` on hard blocks).
    3. `redline-weekly-policy-parity` (`time.scheduled` weekly Delta-Only check → `node hooks/scanner.js --format digest` + `/redline-policy` & `/redline-regulatory` drift report).
  - Verify `hooks/memory.js` loads cleanly and passes an inline smoke test using an isolated temp `CREW_CONFIG_DIR` verifying canonical paths, compartment wall isolation, anti-poisoning rejection, GRPO signal isolation, and token-budget capping.
