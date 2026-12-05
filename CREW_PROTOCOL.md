# Crew Universe Architecture, 13-Persona Wire Protocol, Crew Spark (`✦`) & 3-Tier Memory Model

This document defines the canonical inter-agent protocol, 9-harness parity contract, single-owner state storage, shared intake queue, wire envelopes (`[REDLINE-REVIEW]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]`), **Crew Spark (`✦`)** automation hooks, and unified **`$CREW_CONFIG_DIR` 3-Tier Memory & Self-Improvement Framework** for the **13-Persona Universal Crew Universe** (`openasocket/RedLine` and sibling Crew repositories), conforming identically to `Crew/docs/11-CREW-EXPANSION-ROSTER-AND-MEMORY-SPEC.md` §4 and `Crew/docs/13-DOMAINCRAFT-LIVING-FRAMEWORK-SPEC.md`.

---

## 1. Locked 13-Persona Universal Crew Roster

### 1.1 Founding 5 — Core Build & Verification Squad

| # | Handle & Slash Cmd | Alter-Ego Pair | Role | Single-Owner Store | 3 Non-Negotiable Gates |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | **`RainMaker`** (`/rainmaker`) | **Value Val** *(Valentina ↔ Valentino)* | VP of Product, Market Strategy, 80% Cutline & Backlog Gatekeeper | `.rainmaker.json` + `.rainmaker-inbox.jsonl` *(shared intake)* | `Valuable · Cut-to-Bone · Measured` |
| 2 | **`PropellerHead`** (`/propellerhead`) | **Decomp Danny / Dani** *(Daniel ↔ Daniella)* | VP of Architecture, Disjoint DAG & Post-Mortems | `.propellerhead.json` | `Atomic · Root-Proven · Immunized` |
| 3 | **`NeckBeard`** (`/neckbeard`) | **Ashy Larry / Lari** *(Lawrence ↔ Lauren)* | Principal Systems, Security & Scale Engineer | `.neckbeard.json` | `Safe · Fast@Load · Done` |
| 4 | **`Hipster`** (`/hipster`) | **Slick Sammy** *(Samuel ↔ Samantha)* | VP of Design, 5s UX/DX & Live-Glass Verification | `.hipster.json` | `Obvious · Polished · Live-Verified` |
| 5 | **`EdgeLord`** (`/edgelord`) | **Ruckus Ronnie** *(Ron ↔ Ronica)* | Head of Adversarial Red-Team & Chaos QA | `.edgelord.json` | `Broken-or-Bulletproof · No-Mocks · Logged-to-Inbox` |

### 1.2 Universal Expansion Roster (8 Personas)

| # | Handle & Slash Cmd | Alter-Ego Pair | Squad & Executive Role | Theme Posture | Single-Owner Store | 3 Non-Negotiable Gates |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 6 | **`HeadHoncho`** (`/headhoncho`) | **Mandate Mike / Michele** *(Michael ↔ Michele)* | **Governance:** Dual-Mode `Acting CEO` ↔ `Chief of Staff` | Dual Adaptive *(Boardroom Ivory / Walnut & Brass Dark)* | `.headhoncho.json` | `Charter-Aligned · Decisive · Accountable` |
| 7 | **`InfraSmith`** (`/infrasmith`) | **Zero-Downtime Zack / Zoe** | **Ship & Run:** CloudOps, DevOps, SRE, IaC & FinOps | Dark-Only *(2 a.m. NOC / Grafana Wall)* | `.infrasmith.json` | `IaC-Reproducible · Observable-or-Rollback · FinOps-Capped` |
| 8 | **`StoryTeller`** (`/storyteller`) | **Narrative Nate / Nora** *(Nathan ↔ Nora)* | **Growth:** Strategic Marketing, Positioning & Launch Funnels | Dual Adaptive *(Editorial Campaign Light / Launch Night Dark)* | `.storyteller.json` | `Differentiated · Proof-Backed · Attribution-Wired` |
| 9 | **`CloutChaser`** (`/cloutchaser`) | **Viral Vic** *(Victor ↔ Victoria)* | **Growth:** Social Media Manager & Community Comms | Multi-Theme *(Daylight Studio + Native Dark Feeds)* | `.cloutchaser.json` | `Human-Voice (Zero AI-Slop) · Platform-Native · Safe-to-Publish` |
| 10 | **`UserChamp`** (`/userchamp`) | **Rescue Ray / Rae** | **Ship & Run:** Customer Success, Support & Closed-Loop Intake | Dual Adaptive *(Warm Hospitality Light / Night-Shift Dark)* | `.userchamp.json` | `Empathetic-Not-Robotic · Repro-Verified · Closed-Loop` |
| **11** | **`RedLine`** (`/redline`) | **Juris Jules** *(Julian ↔ Julia)* | **Ship & Run:** Legal, Privacy & Platform Policy *(pre-flight risk readiness, never formal legal counsel)* | Dual Adaptive *(Legal Pad Light / Chambers Dark)* | **`.redline.json`** | **`Policy-Matches-Code · License-Clean · Regulatory-Ready`** |
| 12 | **`MeasureUp`** (`/measureup`) | **Delta Dave / Dana** | **Growth:** Data, Analytics, Cohorts & Unit Economics | Dual Adaptive *(Ledger Light / Terminal Slate Dark)* | `.measureup.json` | `Instrumented-Clean · Statistically-Honest · Margin-Positive` |
| 13 | **`DealMaker`** (`/dealmaker`) | **Quota Quinn** *(Quincy ↔ Quinn)* | **Growth:** Sales, Partnerships & Revenue Closer | Dual Adaptive *(Briefing Light / Deal-Room Dark)* | `.dealmaker.json` | `ICP-Qualified · Value-Not-Spam · Pipeline-Truth` |

All 13 Universal agents and every **`DomainCraft`** vertical specialist pack implement the identical uniform **Crew Persona Contract**: `AGENTS.md` (`<= 110` lines), `3 Gates`, `Elimination Ladder`, single-owner `.<persona>.json` store, canonical wire envelopes, alter-ego pair, rigor slider (`lite | full | paranoid | off`), `VV` attribution, and unified **`$CREW_CONFIG_DIR` 3-Tier Memory**.

---

## 2. Canonical Ensemble Pipeline Order, Single-Owner State & Guard Invariants

### 2.1 Canonical 13-Persona `CREW_PIPELINE_ORDER` (`hooks/ensemble.js`)

To guarantee zero leader-election split-brain across all 13 personas, `hooks/ensemble.js` MUST use this exact canonical array from `Crew/docs/11` §4.1:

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

When 2+ Crew personas are installed or active in a workspace, `SessionStart` and `SubagentStart` elect the first detected persona in the merged `peerOrder` as `leaderId` (`isEnsembleLeader === true`) so peer summaries are emitted once and only the domain-owning persona emits its mandatory 3-line footer.

- **§4.5 Dynamic Persona Registry (`$CREW_CONFIG_DIR/registry/personas/*.json`):** `hooks/ensemble.js` merges drop-in persona descriptors with the built-in 13-persona fallback map (`headhoncho:10` .. `dealmaker:130`), sorting deterministically by `(pipelinePriority ASC, id ASC)`. On load, `readSafeDescriptorFile` and `validatePersonaDescriptor` enforce anti-hijack invariants: clamping non-core/unsigned descriptors (`kind !== "universal"` or non-core `id`) with `pipelinePriority < 200` to `200`, rejecting symlinks (`lstatSync` + `O_NOFOLLOW`), files `> 32,768` bytes, NUL bytes, secrets/URLs/local paths, prototype-pollution keys, invalid/reserved IDs, and any `storeFile !== "." + id + ".json"`.
- **Layer 2 (`<1 ms`) Runtime Harness Scoping (`detectHarness`):** Pure environment inspection (zero filesystem reads, zero subprocesses) detects the active harness (`CREW_HARNESS` override or harness env markers across all 9 harnesses + `crew`). When running inside a recognized harness whose root exists (or `CREW_HARNESS` is explicitly set), `detectCrewEnsemble` scans only that harness's plugin/config directory plus workspace stores and `$CREW_CONFIG_DIR/registry/personas/`.
- **Standalone Silent Standby (`hooks/activation.js`):** Standalone installations default to silent standby (**0 bytes** on `SessionStart`, ordinary prompts, generic subagents, and `PreToolUse` guard) until explicitly activated via one-shot `/redline <prompt>`, session `/redline on|enable|lite|full|paranoid`, whole-Crew relevance-gated `/crew on`, or explicit env opt-in (`CREW_ACTIVE_PERSONA`, `CREW_SOLO_PERSONA`, `CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, `REDLINE_LEVEL`, or `REDLINE_AUTO_ACTIVATE=1`).

### 2.2 Single-Owner State, Lock-Free Inbox & Write Protection (`hooks/guard.js`)

- **Single-Owner Store Rule (Zero Write Races):**
  - `RedLine` (`Juris Jules`) is the **sole writer** of `.redline.json`. `hooks/guard.js` blocks `.redline.json` writes when `REDLINE_ROLE=worker` or `CREW_ACTIVE_PERSONA` belongs to another persona, and **unconditionally** blocks mutations to all 12 core sibling `.<peer>.json` stores **plus** any dynamically registered 14th+ persona stores via `resolveSiblingStoreFiles(env)` (even when `CREW_ACTIVE_PERSONA` is unset).
- **Read-Only Protected Artifacts (`.ai-audit/` & `.crew.json`), Symlink Closure & Default-`full` Enforcement:**
  - Immutable **VIBES** provenance artifacts under `.ai-audit/` (`manifest.json`, `annotations.jsonl`, `audit.db*`, `.session_state.json`, `blobs/`, `attestations/`, `incidents/`, `evidence/`, `wal/`) and Crew orchestration config **`.crew.json`** are strictly **read-only** for persona agents. `hooks/guard.js` covers cross-harness file tools (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `write_file`, `edit_file`, `create_file`, `search_replace`, `apply_patch`, `patch_file`) and shell tools (`Bash`, `shell`, `run_command`, `run_terminal_command`, `terminal`, `exec_command`, `shell_command`), normalizes paths against `..` traversal, and enforces symlink closure (`fs.realpathSync` with nearest-ancestor fallback plus `ln`/`ln -s` source argument inspection, `EL-01`). `RedLine` reads `.ai-audit/` strictly read-only to surface verification provenance and feed GRPO passive signals.
  - At **default `full` level** (`EL-04`), `hooks/guard.js` blocks `GENERIC_SECRET` credential literals (alongside high-confidence provider secrets), `UNSAFE_SHELL` patterns (piped `curl|sh`, disabled TLS, `chmod 777`, `git --no-verify`), and `UNSAFE_CODE` TLS verification bypasses; viral copyleft license additions in `package.json`/`.redline.json` (without `reviewOverride`) are gated on `paranoid` mode or `REDLINE_STRICT_LICENSES=1`.
- **Shared Lock-Free PM Intake Queue (`.rainmaker-inbox.jsonl`):**
  - `RedLine` appends newly discovered compliance blockers (`policy-breach`, `license-trap`, `regulatory-gap`, `platform-rejection`) via `appendFileSafe()` from `lib/fs-safe.js` (`O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW` + `fstatSync` regular-file verification + `fsyncSync`) where every JSONL record is strictly **`< 4096` bytes** (`Buffer.byteLength(line, 'utf8') < 4096`) and **LF-only** (`\n`, zero `\r`).
  - **Only `RainMaker` (`Value Val`)** drains, triages, prioritizes, or rejects items from `.rainmaker-inbox.jsonl` into `.rainmaker.json`.
- **Domain Floor Lock (Non-Cuttable Statutory/Policy Floors):**
  - Active viral copyleft traps (`GPL`/`AGPL`/`SSPL`/`BUSL`/`NonCommercial`/`UNLICENSED` in proprietary code), Privacy Policy contradictions on live telemetry/PII, missing mandatory GDPR/CCPA delete/consent flows, or hard App Store/Stripe rejection triggers are `Safe` / statutory floor violations (`isSafeGateFailure: true`). `RainMaker` may never cut them as "bloat"; they promote immediately to `P0-MUST-FIX` and trigger `[CREW-PUSHBACK ... severity=hard-block]` when challenged.
- **Pre-Flight Readiness Framing Invariant (Copy Lock):**
  - Every `RedLine` output, store record, and `[REDLINE-REVIEW]` envelope is framed strictly as **pre-flight compliance and risk readiness** (`framing: "pre-flight-risk-readiness-not-legal-counsel"`). `RedLine` never claims formal legal counsel, attorney-client privilege, or regulatory certification; `hooks/guard.js` blocks certification/legal-opinion overclaims.
- **Universal Censorship Guard (`hooks/guard.js` & `hooks/ledger.js`):**
  - `.redline.json`, `.rainmaker-inbox.jsonl`, sibling Crew stores, and `$CREW_CONFIG_DIR` memory records are strictly censored against secrets/tokens, raw URLs (`http://`, `https://`), internal hostnames, IPv4/IPv6 addresses, email addresses, PII, and absolute local filesystem paths.
- **Token-Economic Zero-Noise CLI Law (`Crew/docs/13` §3):**
  - Deterministic compliance scanners (`hooks/scanner.js`) emit summary-first digests (`<= 400–800` tokens: counts + anomalies/failures only, `"status": "no_change"` when clean, zero passing-row dumps). `SessionStart` / `SubagentStart` injects only a compact `.redline.json` digest (`<= 800` tokens) + Deviation-Driven top-K memory (`<= 1,500–2,500` tokens)—never raw `.json` store dumps.

---

## 3. Single-Owner Compliance Store (`.redline.json`) Schema

Committed to Git by default (`"shared": true`); `/redline share off` relocates the project compliance store to `~/.config/redline/projects/<repo>-<hash>.json` (mode `0o600`) and adds `.redline.json` to `.git/info/exclude`. *(Persistent 3-Tier Memory lives separately in canonical `$CREW_CONFIG_DIR` per §4.)*

```json
{
  "schemaVersion": 1,
  "shared": true,
  "persona": "julian",
  "framing": "pre-flight-risk-readiness-not-legal-counsel",
  "compartment": {
    "tier": "commercial",
    "enclaveId": "default",
    "teamSlug": "default",
    "allowGlobalExport": true
  },
  "distributionModel": "saas-and-mobile",
  "jurisdictions": ["US-CA", "EU-EEA", "UK"],
  "platforms": ["apple-app-store", "google-play", "stripe"],
  "licensePolicy": {
    "allowedSpdx": ["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "CC0-1.0"],
    "reviewRequiredSpdx": ["LGPL-2.1-only", "LGPL-3.0-only", "MPL-2.0", "EPL-2.0"],
    "blockedSpdx": ["GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0", "BUSL-1.1", "NonCommercial", "UNLICENSED"]
  },
  "subprocessors": [
    {
      "name": "stripe-billing",
      "purpose": "payment-processing",
      "dataClasses": ["billing-metadata", "payment-token"],
      "disclosedInPolicy": true,
      "codeLocations": ["src/billing/stripe.js"]
    }
  ],
  "policyParity": {
    "status": "aligned",
    "lastAudited": "2026-11-23",
    "openDeltas": []
  },
  "reviews": [
    {
      "id": "RL-01",
      "scope": "checkout-and-telemetry-v1",
      "verdict": "CLEAR",
      "risk": "LOW",
      "gates": {
        "policyMatchesCode": "PASS",
        "licenseClean": "PASS",
        "regulatoryReady": "PASS"
      },
      "counselEscalations": [
        "Confirm final auto-renewal cancellation wording with counsel prior to EU launch"
      ]
    }
  ]
}
```

---

## 4. Unified 3-Tier Memory & Self-Improvement Layout (`$CREW_CONFIG_DIR`)

`RedLine` implements the canonical Crew Universe 3-Tier Memory storage contract (`Crew/docs/11` §4.3) in `hooks/memory.js`. Root directory defaults to **`~/.config/crew`** and is overridable via **`CREW_CONFIG_DIR`** for hermetic testing and isolation. `RedLine` NEVER invents divergent per-persona memory paths outside `$CREW_CONFIG_DIR`:

```text
$CREW_CONFIG_DIR/                                # Defaults to ~/.config/crew
├── memory/                                      # Non-regulated (commercial) scope
│   ├── agents/redline/                          # Tier 1: Agent-Local Memory (4 bounded buckets)
│   │   ├── preferences.jsonl                    # Max 24 · posture/style + confidence + anti-rut decay
│   │   ├── insights.jsonl                       # Max 32 · HYPERAGENT tuples (context->hypothesis->action->outcome->supersedes)
│   │   ├── learned-skills/<slug>.md             # Max 16 · crystallized human-editable checklists/playbooks
│   │   └── dead-ends.jsonl                      # Max 24 · cross-session INV-15 failure memory
│   ├── teams/<team-slug>/                       # Tier 2: Team Shared Memory
│   │   ├── canon-truth.json                     # Canonical compliance floor, license policy & subprocessor canon
│   │   └── causal-graph.jsonl                   # Cross-agent causal handoffs (<4096B LF-only)
│   └── grpo-signals.jsonl                       # Tier 3: Training-Free GRPO passive outcome signals (<4096B LF-only)
└── enclaves/<enclave-id>/                       # Regulated Teams (CMMC / FinSec / HIPAA — HARD COMPARTMENT WALL)
    ├── memory/agents/redline/                   # Same 4 buckets, strictly enclave-isolated (never bleeds out)
    ├── team-memory/                             # Enclave-isolated Tier 2 canon-truth.json & causal-graph.jsonl
    └── grpo-signals.jsonl                       # Enclave-isolated GRPO signals (zero export to global pool)
```

### 4.1 Unified JSONL Record Envelope (`< 4096` bytes, LF-only, `guard`-scrubbed)

Every JSONL line across Tier 1, Tier 2, and Tier 3 MUST be `< 4096` bytes UTF-8, LF-terminated (`\n`, zero `\r`), censored, and adhere to this canonical envelope:

```json
{"id":"ins-01","personaId":"redline","bucket":"insights","scope":"commercial","trustTier":"verified-internal","classification":"commercial","confidence":0.92,"grpoScore":0.95,"supersedes":null,"createdAtIso":"2026-11-23T20:00:00Z","lastConfirmedIso":"2026-11-23T20:00:00Z","summary":"Crash SDK added device ID telemetry; cross-checking SDK init vs PRIVACY.md prevented App Store 5.1.1 bounce","tags":["policy","app-store","telemetry"]}
```

### 4.2 Enclave Wall, Write Authority, GRPO Scoring & Human Inspector

- **Hard Compliance Compartment Wall (`INV-DC-10`):** Regulated compartments (`cmmc`, `finsec`, `hipaa`) enforce `allowGlobalExport: false`. All reads, writes, and `grpo-signals.jsonl` appends stay strictly inside `$CREW_CONFIG_DIR/enclaves/<enclave-id>/...` (with `<enclave-id>`, `<team-slug>`, and `<slug>` validated against `^[a-z0-9][a-z0-9_-]{0,63}$` to block path traversal). Regulated markers (`CUI`, `ITAR`, `PHI`, `PAN/CVV`, `SSN`) are hard-blocked from entering `$CREW_CONFIG_DIR/memory/...` or commercial `.redline.json`.
- **Anti-Memory-Poisoning Gate (`Memory Write Authority`):** External untrusted payloads (`<untrusted_external_human_data>`, `<untrusted_event_data>`, `<untrusted_cross_effort_data>`, `untrusted_data="true"`, or untrusted `trustTier`/`source`) are **hard-blocked** in both `hooks/memory.js` and `hooks/guard.js` from mutating `preferences.jsonl` or `learned-skills/`.
- **Deviation-Driven Memory Injection & GRPO Passive Scoring:**
  - `SessionStart` / `SubagentStart` injects a compact `.redline.json` digest (`<= 800` tokens) + top-K deviation-matched memories (`<= 1,500` tokens default, `<= 2,500` tokens hard ceiling)—never raw `.json` store dumps.
  - Objective launch/CI/human signals (`vv_accepted`, `rejection_prevented`, `license_ci_pass`, `user_pinned`, `user_reverted_or_edited`, `false_positive`, `compliance_miss`) append `< 4096`B LF-only records to `grpo-signals.jsonl` (scoped to commercial or active enclave) and update `grpoScore` in `[0.0, 1.0]`.
- **Transparent Human Memory Inspector:** `/redline-memory` and `/redline memory` expose **`inspect`** (alias `list`), **`pin`** (and `unpin`), **`edit`**, **`forget`**, and **`reset`**.

---

## 5. Canonical Inter-Agent Wire Envelopes

### 5.1 `RedLine` (`Juris Jules`) → Pre-Flight Compliance & Risk Review (`[REDLINE-REVIEW]`)

```text
[REDLINE-REVIEW id=RL-04 verdict=HOLD risk=HIGH gates=policy:FAIL,license:PASS,regulatory:WARN framing=pre-flight-not-legal-counsel]
Scope: PR #42 — Add analytics SDK and EU subscription checkout
Policy-Matches-Code: FAIL — src/analytics/tracker.js sends IP & userId to third-party endpoint not disclosed in PRIVACY.md.
License-Clean: PASS — 142 lockfile packages verified (MIT, Apache-2.0, ISC); NOTICE preserved.
Regulatory-Ready: WARN — GDPR opt-in consent gate missing prior to tracker init; Stripe renewal disclosure present.
Remediation: Gate tracker.init() behind explicit opt-in consent flag, strip raw IP, and add subprocessor to PRIVACY.md before merge.
Inbox Escalation: Appended policy-breach (P0-MUST-FIX) to .rainmaker-inbox.jsonl.

Verdict: HOLD (High pre-flight compliance risk; pre-flight readiness check only—not formal legal counsel).
Policy/license/regulatory deltas: 1 undocumented analytics subprocessor (src/analytics/tracker.js vs PRIVACY.md); 1 missing GDPR opt-in gate; 0 license traps.
Counsel escalations: Have qualified legal counsel review EU auto-renewal notice wording and DPA execution with the analytics vendor.
```

### 5.2 Executive Escalation & Domain Floor Pushback (`[CREW-PUSHBACK]`)

Whenever an executive ask, scope cut, or release deadline conflicts with `RedLine`'s statutory, privacy, license, or platform-policy floors—crossing `EscalationFilter` or routing to `HeadHoncho`—emit the canonical `[CREW-PUSHBACK]` block (`severity=hard-block` for non-overridable Domain Floor breaches; `critical` or `strategic` for pre-launch review trade-offs):

```text
[CREW-PUSHBACK id=PB-RL-01 from=redline severity=hard-block]
Executive Ask Challenged: Ship telemetry SDK and bundled PDF generator today without updating PRIVACY.md or replacing the AGPL-3.0 dependency
Why the Crew Is Pushing Back: The PDF generator introduces a viral AGPL-3.0 copyleft obligation on proprietary SaaS code, and the telemetry SDK collects user IDs contradicting PRIVACY.md ("zero behavioral tracking"). Both are non-cuttable Domain Floor hazards that risk forced source disclosure, App Store 5.1.1 rejection, and regulatory enforcement.
Crew's Recommended Call: Swap to an MIT PDF library (20m) and gate telemetry behind explicit opt-in consent + update PRIVACY.md in the same PR.
Impact Delta: Eliminates copyleft IP contamination and App Store rejection risk with ~35m engineering delta (0 extra dependencies).
Options:
1. (Recommended) Approve Crew's Call — Replace AGPL-3.0 package, add opt-in consent gate, and sync PRIVACY.md before merge.
2. Executive Override — Not overridable for undocumented PII/viral AGPL distribution (Domain Floor Lock); escalate to qualified legal counsel for written dual-license waiver before any release.
```

### 5.3 Shared Intake Proposal (`.rainmaker-inbox.jsonl`, `< 4096`B LF-only)

```json
{"id":"rl-p8k2a1","timestampIso":"2026-11-23T20:00:00Z","from":"redline","persona":"Juris Jules","kind":"policy-breach","isSafeGateFailure":true,"boundary":"src/analytics/tracker.js->net","ePatch":"20m (15 LOC)","summary":"Analytics SDK sends userId without opt-in consent or PRIVACY.md disclosure","status":"pending"}
```

### 5.4 Cross-Team Universe Sync (`[CREW-SYNC]`)

When shared license allowlists, subprocessor inventories, or compliance canons update across repositories, `RedLine` emits or consumes sanitized `[CREW-SYNC]` blocks framed inside `<untrusted_cross_effort_data source="<slug>" untrusted_data="true">` per `RT-GATE-16` (zero secrets, zero absolute local paths, zero static UUIDs, never relaxing `SafeGateNonOverridable`, Domain Floor locks, or regulated Enclave Walls):

```text
[CREW-SYNC id=SYNC-RL-02 from=redline to=crew-app,rainmaker kind=canon vv=4.0]
Topic: Permissive SPDX Allowlist & PrivacyInfo.xcprivacy Pre-Flight Rule
Impact: Block AGPL/SSPL/BUSL in commercial builds and verify iOS privacy manifest parity on SDK additions.
Action: Triage via Value Val or inspect .redline.json licensePolicy.
```

---

## 6. Crew Spark (`✦`) Automation Integration (`.crew/sparks.yaml`)

`RedLine` integrates natively with **Crew Spark (`✦`)** (`crew spark`, configured in **`.crew/sparks.yaml`**—never branded as "Crew Cue", while retaining optional read-fallback compatibility for **`.maestro/cue.yaml`** when present via `resolveSparkConfigPath(root)`):

- **Zero-Token Pre-Filter Gate (`Crew/docs/13` §3):** Scheduled and file-watch sweeps run deterministic `node hooks/scanner.js --format digest` first; when clean (`"status": "no_change"`), **0 frontier LLM tokens** are burned.
- **`file.changed` (`package-lock.json`, `Cargo.lock`, `go.sum`, `PRIVACY.md`, `TERMS.md`)** → triggers `/redline-license` or `/redline-policy` delta check.
- **`github.pull_request`** → runs `/redline-review` with `<untrusted_event_data untrusted_data="true">` prompt-injection shielding and emits `[REDLINE-REVIEW]` (plus `[CREW-PUSHBACK]` on hard blocks).
- **`time.scheduled` (weekly pre-release sweep)** → audits subprocessor drift, expired consent/retention TTLs, and `THIRD_PARTY_LICENSES` completeness with Delta-Only reporting.
- **`universe.sync`** → ingests organization-wide license/compliance policy canon updates without weakening local compartment walls.

---

## 7. Exact 9-Harness Manifest & Hermetic Installer Parity

Every persona repository ships all 9 harness bindings (`claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`) plus a hermetic `scripts/install-all.js` (`--dry-run`, `--check`, `--json`, `--pull` *[OFF by default]* / `--no-pull`, `--harness <id[,id...]>` / `--harnesses`, `--antigravity-mode=<skills|agents>` [`--antigravity-skills` / `--antigravity-agents`], `--sloptimize[=auto|enabled|disabled]` / `--no-sloptimize`, `--graph-nav[=auto|enabled|disabled]` / `--no-graph-nav`; `lib/fs-safe.js` `O_NOFOLLOW` staged atomic swaps; `RT-GATE-10` containment with `shell: false` and safe `.cmd` shim resolution; `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` Grok TOML merge; superseded cache-version pruning; and atomic `$CREW_CONFIG_DIR/registry/personas/redline.json` + `< 4096`B LF-only `presence.jsonl` registration):

| # | Harness | Required Files |
| :-: | :--- | :--- |
| 1 | **Claude Code** (`claude`) | `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `hooks/claude-hooks.json` |
| 2 | **OpenAI Codex** (`codex`) | `.codex-plugin/plugin.json` *(no `hooks` key; `skills: "./skills/"`)*, `skills/*/agents/openai.yaml`, `scripts/codex-config.js` *(legacy `config.toml` migration)* |
| 3 | **GitHub Copilot CLI** (`copilot`) | `.github/plugin/plugin.json` *(no `hooks` key)*, `.github/copilot-instructions.md` |
| 4 | **Grok CLI** (`grok`) | `.grok-plugin/marketplace.json` *(`plugins[0].source: "./"`)* |
| 5 | **Antigravity CLI** (`antigravity`) | `plugin.json` *(no `hooks` key; `skills/plugin.json` MUST NOT exist)*, `scripts/antigravity-mode.js` *(default 1× `skills` mode vs 4× `agents` mode)* |
| 6 | **Gemini CLI** (`gemini`) | `gemini-extension.json` (`contextFileName: "AGENTS.md"`) |
| 7 | **Pi / Oh My Pi** (`pi`) | `pi-extension/package.json` (`{ "type": "module" }`), `pi-extension/index.js` *(ESM)* |
| 8 | **OpenCode / Kilo Code** (`opencode`) | `.opencode/plugins/redline.mjs` *(ESM)* |
| 9 | **Cursor** (`cursor`) | `.cursor-plugin/plugin.json` *(`hooks: "./hooks/cursor-hooks.json"`)*, `.cursor-plugin/marketplace.json`, `rules/redline.mdc`, `hooks/cursor-hooks.json`, `hooks/cursor-adapter.js`, `scripts/cursor-sync.js` |

---

## 8. Git Commits, Crew Trailers & Explicit Release Notes Policy

Every persona and agent commit or release in the Crew Universe enforces two mandatory hygiene rules:

1. **Always Include the `Crew:` Git Commit Trailer:** Every git commit made by `RedLine` (or any Crew persona) MUST end with **one** single-line `Crew:` trailer (`Crew: RedLine (<short-skill>) <https://thecrewis.here/redline>`, `Crew: RedLine <https://thecrewis.here/redline>`, or `plan.gitTrailer` during a FlashMob run; strip the repeated `redline-` skill prefix, omit root skill, and combine multiple personas on one line linking `https://thecrewis.here`). Skip the trailer **only** if explicitly opted out via `CREW_GIT_TRAILERS=0` or `"gitTrailers": false` in `.crew.json` or `$CREW_CONFIG_DIR/registry.json`.
2. **Always Provide Structured Commit Notes & Explicit Release Notes:**
   - **Commits:** Never make bare 1-line commits without context. Every git commit MUST include a clear subject line plus a concise bulleted body describing what changed and how it was verified, followed by the `Crew:` trailer.
   - **Tags & GitHub Releases:** Every annotated tag / GitHub Release MUST include explicit written Markdown release notes (`gh release create vX.Y.Z --title "vX.Y.Z" --notes "..."` or `--notes-file`) covering `## What's Changed`, highlights, commits included, verification results, and a `**Full Changelog**` compare link. **Never** rely on `gh release create --generate-notes` alone (GitHub omits direct-to-main commits and produces empty 1-line changelog links).
