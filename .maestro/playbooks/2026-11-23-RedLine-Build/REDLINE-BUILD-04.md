# RedLine Build Phase 4: Standardized 3-Tier Memory Module & Crew Spark (`✦`) Templates

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Implements the Crew Universe 3-Tier Memory engine with Hard Compliance Compartment Wall, Anti-Memory-Poisoning Gate, GRPO passive scoring, and deviation-driven token-bounded injection." -->

Sequential order: Phase 4 of 6 (depends on Phase 3 `hooks/lib.js` and `hooks/ledger.js`).
Specification authority: `CREW_PROTOCOL.md` §4 & Crew Universe Expansion Canon (`docs/11-CREW-EXPANSION-ROSTER-AND-MEMORY-SPEC.md` §3).

- [ ] Create `hooks/memory.js` implementing Tier 1 bounded storage and human controls:
  - Enforce hard bucket caps (`MAX_PREFERENCES = 24`, `MAX_INSIGHTS = 32`, `MAX_LEARNED_SKILLS = 16`, `MAX_DEAD_ENDS = 24`) and strict censorship (`sanitizeText` from `hooks/ledger.js`).
  - Support `preferences` (`{ id, key, value, confidence, pinned, updatedAt, staleAfterDays }`) with anti-rut staleness decay (`applyStalenessDecay(prefs, now)` lowering unpinned stale entries' confidence over time without deleting pinned entries).
  - Support `insights` (`HYPERAGENT` causal tuples `{ id, context, hypothesis, action, verifiedOutcome, supersedes, grpoScore, compartmentTier, updatedAt }`) with supersede-chaining so newer verified insights demote superseded ones.
  - Support `learnedSkills` (`{ id, title, steps, grpoScore, pinned, updatedAt }`) and `deadEnds` (`{ id, signature, failure, avoidance, occurrences, lastSeenAt }`) with deduplication by `signature` (`INV-15` repeated-failure prevention).
  - Implement transparent human controls: `listMemories(ledger, filters)`, `pinMemory(ledger, id, pinned)`, `editMemory(ledger, id, patch)`, `forgetMemory(ledger, id)`, and `resetMemory(ledger, { keepPinned })`.

- [ ] Implement Tier 2 Hard Compliance Compartment Wall and Tier 3 Anti-Memory-Poisoning Gate in `hooks/memory.js`:
  - **Hard Compliance Compartment Wall (`validateCompartmentTransfer(entry, targetCompartment)`):**
    - Regulated compartment tiers: `REGULATED_TIERS = new Set(['cmmc', 'finsec', 'hipaa'])`.
    - Scan text for regulated data markers (CUI/ITAR markings, PCI PAN/CVV sequences, HIPAA Safe-Harbor PHI markers, SSN patterns).
    - Strictly block exporting, syncing, or promoting any memory from a regulated compartment (or containing regulated markers) into a `commercial` compartment or global cross-workspace cache (`~/.config/redline/memory-global.json`). Return `{ allowed: false, reason }` and never silently downgrade `compartmentTier`.
  - **Anti-Memory-Poisoning Gate (`validateMemoryWrite(bucket, payload, writeContext)`):**
    - Detect untrusted envelope tags (`<untrusted_external_human_data`, `<untrusted_event_data`, `<untrusted_cross_effort_data`, `untrusted_data="true"`) OR `writeContext.source` in `['untrusted', 'external-human', 'webhook', 'cross-effort', 'spark-event']`.
    - Hard-block any mutation to `preferences` or `learnedSkills` originating from untrusted payloads (`{ allowed: false, code: 'MEMORY_POISONING_BLOCKED', reason }`).
    - Permit read-only observation or quarantined candidate logging only when explicitly sanitized and never promoted into `preferences` / `learnedSkills` without trusted human or verified internal execution authority.

- [ ] Implement Tier 3 Deviation-Driven Memory Injection and Training-Free GRPO Passive Scoring in `hooks/memory.js`:
  - `scoreMemoryOutcome(ledger, id, signal)`: Updates `grpoScore` deterministically in `[0.0, 1.0]` based on objective signals (`vv_accepted: +0.15`, `rejection_prevented: +0.20`, `license_ci_pass: +0.10`, `user_pinned: +0.15`, `user_reverted_or_edited: -0.15`, `false_positive: -0.20`, `compliance_miss: -0.35`).
  - `selectRelevantMemories(ledger, { taskText, files, domain, maxTokens = 1500 })`: Scores memories by domain/keyword/file-signature match + `grpoScore` + `pinned` boost + recency, filters out superseded insights and compartment-mismatched entries, and packs a compact Markdown digest guaranteed `<= maxTokens * 4` chars (default `<= 1,500` tokens, hard ceiling `2,500` tokens) so `.redline.json` never bloats session prompts.

- [ ] Create starter **Crew Spark (`✦`)** automation template in `templates/sparks.yaml`:
  - Define a clean, valid `.crew/sparks.yaml` template (using canonical `{{SPARK_*}}` template variables — NOT legacy Cue naming) containing 3 ready-to-use RedLine compliance automations under `pipeline_name: "redline-preflight-shield"`:
    1. `redline-lockfile-license-watch` (`file.changed` watching lockfiles → `/redline-license` check).
    2. `redline-pr-policy-review` (`github.pull_request` with `<untrusted_event_data untrusted_data="true">` shielding → `/redline-review` pre-flight check).
    3. `redline-weekly-policy-parity` (`time.scheduled` weekly Delta-Only check → `/redline-policy` + `/redline-regulatory` drift report).
  - Verify `hooks/memory.js` loads cleanly and passes an inline smoke test verifying compartment wall isolation, anti-poisoning rejection, and token-budget capping.
