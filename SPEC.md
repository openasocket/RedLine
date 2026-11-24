# RedLine (`Juris Jules` — Julian ↔ Julia) — Technical Specification

> **Pre-Flight Compliance & Risk Readiness Invariant:** RedLine (`Juris Jules`) provides automated engineering pre-flight legal, privacy, OSS license, and platform-policy risk readiness. RedLine **never** provides formal legal counsel, establishes an attorney-client relationship, or issues regulatory certifications. All persisted records and wire outputs carry `framing: "pre-flight-risk-readiness-not-legal-counsel"` and surface concrete questions for qualified legal counsel review.

---

## 1. Locked Persona Identity & Shared Pitch

| Attribute | Locked Value |
| :--- | :--- |
| **Handle / Repository** | `RedLine` (`/redline`, `/jules`), `openasocket/RedLine` |
| **Alter-Ego Pair** | **Juris Jules** (`Julian` ↔ `Julia`, default `julian`) |
| **Role & Squad** | **Ship & Run** — Legal, Privacy & Platform Policy (Terms/Privacy vs. code parity, OSS license hygiene, GDPR/CCPA, App Store / Google Play / Stripe rules) |
| **Visual Theme Posture** | Dual Adaptive — **Legal Pad Light** *(default: `#FDFBF3` ivory, `#B91C1C` crimson redline ink, `#1C1917` walnut charcoal, `#B45309` brass seal)* / **Chambers Dark** *(`#141210` mahogany obsidian, `#EF4444` redline crimson, `#F5F0E6` parchment, `#D97706` antique gold)*, harmonized under the Crew Universe Didot `C✦` / `Crew✦` display mark |
| **3 Non-Negotiable Gates** | `Policy-Matches-Code · License-Clean · Regulatory-Ready` |
| **Single-Owner Store** | `.redline.json` *(sole writer: RedLine)* |
| **Unified 3-Tier Memory Root** | `$CREW_CONFIG_DIR` *(defaults to `~/.config/crew`)* |
| **Canonical Wire Envelopes** | `[REDLINE-REVIEW]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]` |
| **Shared Intake Queue** | `.rainmaker-inbox.jsonl` *(append-only `< 4096`B UTF-8, LF-only; drained solely by RainMaker)* |
| **Automation Engine** | **Crew Spark (`✦`)** (`.crew/sparks.yaml`, `crew spark`, optional read-fallback `.maestro/cue.yaml`) |
| **Rigor Levels** | `lite`, `full` *(default)*, `paranoid`, `off` |

**Shared Pitch (used verbatim across `package.json`, all 8 harness manifests, and `README.md`):**

```text
Pre-flight legal, privacy, OSS license, and platform-policy risk readiness that keeps Policies matched to Code, dependencies License-Clean, and launches Regulatory-Ready without ever masquerading as formal legal counsel.
```

---

## 2. Complete Target Repository Layout

Every tracked artifact across all 6 build phases conforms to this exact layout:

```text
RedLine/
├── AGENTS.md                           # Core persona ruleset (<= 110 lines, mirrored verbatim in skills/redline/SKILL.md)
├── CREW_PROTOCOL.md                    # 13-persona interop, wire envelopes, 3-tier memory & Crew Spark contract
├── LICENSE                             # MIT License (RedLine contributors)
├── README.md                           # Dual-adaptive header, shared pitch, 3 Gates, skills & 8-harness install guide
├── SPEC.md                             # This technical specification
├── package.json                        # Zero-dependency Node >=18 manifest, bin: redline-sync, pi entry
├── plugin.json                         # Antigravity CLI root manifest (NO hooks key)
├── gemini-extension.json               # Gemini CLI manifest (contextFileName: "AGENTS.md")
├── .redline.json                       # Sanitized single-owner compliance store (shared: true by default)
├── .gitignore                          # Excludes local scratch, logs, node_modules, coverage, env files
├── favicon.ico                         # Multi-resolution (16/32/48) ICO brand mark
├── .claude-plugin/
│   ├── plugin.json                     # Claude Code manifest (hooks: ["./hooks/claude-hooks.json"])
│   └── marketplace.json                # Claude Code marketplace catalog
├── .codex-plugin/
│   └── plugin.json                     # OpenAI Codex manifest (skills: "./skills/", hooks: "./hooks/claude-hooks.json")
├── .crew/
│   └── universe-links.json             # Repo-safe Crew Universe topology manifest (zero secrets/URLs/local paths)
├── .github/
│   ├── copilot-instructions.md         # GitHub Copilot concise adapter pointing to AGENTS.md & skills/
│   └── plugin/
│       └── plugin.json                 # GitHub Copilot CLI manifest (skills: "skills/", NO hooks key)
├── .grok-plugin/
│   └── marketplace.json                # Grok CLI marketplace manifest (source: "./skills")
├── .opencode/
│   └── plugins/
│       └── redline.mjs                 # OpenCode / Kilo Code native ESM adapter (setup + server)
├── pi-extension/
│   ├── package.json                    # { "type": "module" }
│   └── index.js                        # Pi / Oh My Pi native ESM extension (commands, status strip, context hooks)
├── agents/
│   ├── redline.md                      # Full Juris Jules subagent definition
│   └── redline-auditor.md              # Read-only compliance, license & policy-parity auditor subagent
├── skills/
│   ├── plugin.json                     # Antigravity CLI skills-dir manifest (skills: ".", NO hooks key)
│   ├── redline/SKILL.md                # Core skill (body byte-for-byte identical to AGENTS.md, <= 110 lines)
│   ├── redline-policy/SKILL.md         # Branch 1: Policy-Matches-Code auditor
│   ├── redline-license/SKILL.md        # Branch 2: OSS SPDX & attribution hygiene scanner
│   ├── redline-regulatory/SKILL.md     # Branch 3: GDPR/CCPA & App Store / Play / Stripe pre-flight auditor
│   ├── redline-review/SKILL.md         # Wire emitter ([REDLINE-REVIEW], [CREW-PUSHBACK], [CREW-SYNC])
│   └── redline-memory/SKILL.md         # Unified $CREW_CONFIG_DIR 3-Tier Memory inspector
├── hooks/
│   ├── claude-hooks.json               # SessionStart, SubagentStart, UserPromptSubmit, PreToolUse wiring (NO hooks/hooks.json)
│   ├── lib.js                          # Shared config, levels, personas, session state, stdin/stdout helpers, rules()
│   ├── ensemble.js                     # Exact 13-persona CREW_PIPELINE_ORDER, leader election & footer adaptation
│   ├── ledger.js                       # Single-owner .redline.json, censorship, inbox appends, wire builders, VIBES & Spark readers
│   ├── scanner.js                      # Zero-Noise SPDX, policy-vs-code, and regulatory/platform scanners + CLI
│   ├── memory.js                       # Canonical $CREW_CONFIG_DIR 3-Tier Memory, Enclave Wall, anti-poisoning & GRPO
│   ├── guard.js                        # PreToolUse guard (.ai-audit/.crew.json RO, single-owner, secrets, overclaims, enclave)
│   ├── prompt.js                       # UserPromptSubmit command router (/redline, /jules, /redline-memory)
│   ├── session-start.js                # SessionStart compact store + deviation-driven memory injector
│   └── subagent-start.js               # SubagentStart compliance floor & compact context propagator
├── templates/
│   └── sparks.yaml                     # Starter Crew Spark (.crew/sparks.yaml) automation template
├── scripts/
│   ├── build-assets.mjs                # Pure Node zero-dependency Dual Adaptive visual asset generator
│   └── install-all.js                  # Hermetic RT-GATE-10 cross-platform 8-harness installer & cache pruner
├── assets/
│   ├── logo.svg, logo.png, logo-dark.svg, logo-dark.png
│   ├── julian.svg, julian.png, julian-dark.svg, julian-dark.png
│   ├── julia.svg, julia.png, julia-dark.svg, julia-dark.png
│   ├── badge.svg, badge.png, badge-dark.svg, badge-dark.png
│   ├── badge-julia.svg, badge-julia.png, badge-julia-dark.svg, badge-julia-dark.png
│   ├── seal.svg, seal.png, seal-dark.svg, seal-dark.png
│   ├── seal-julia.svg, seal-julia.png, seal-julia-dark.svg, seal-julia-dark.png
│   └── icons/
│       ├── favicon-16x16.png, favicon-32x32.png, favicon-48x48.png
│       ├── apple-touch-icon.png, icon-192.png, icon-512.png, icon-1024.png
│       └── redline.icns
└── test/
    ├── hooks.test.js                   # Hooks core, 13-persona ensemble, ledger, scanner, guard, prompt & lifecycle tests
    ├── memory.test.js                  # $CREW_CONFIG_DIR 3-Tier Memory, Enclave Wall, anti-poisoning, GRPO & cap tests
    └── portable.test.js                # 8-harness parity, ESM imports, assets, Crew Spark, installer & path hygiene tests
```

---

## 3. Zero-Dependency Node `>=18` Runtime Contract

1. **Zero External Dependencies:** All hooks, scanners, memory engines, asset builders, installers, and tests run strictly on Node.js `>=18` built-in modules (`node:fs`, `node:os`, `node:path`, `node:crypto`, `node:child_process`, `node:module`, `node:url`, `node:zlib`, `node:test`, `node:assert/strict`). No `node_modules/` installation is ever required.
2. **Atomic Persistence & Least-Privilege Modes:** State files, local configs, and JSON stores write to a sibling `.tmp` file and atomically replace via `fs.renameSync`. Local config/state directories use mode `0o700` and files use mode `0o600`.
3. **Hardened Subprocess Execution (`RT-GATE-10`):** Child processes always execute with `shell: false` and a scrubbed environment (`scrubChildEnv` removing `NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `GIT_SSH_COMMAND`, etc.). Windows `.cmd`/`.bat` shims resolve safely to contained Node scripts run through `process.execPath` with strict rejection of control characters, shell metacharacters, trailing dots/spaces, and `..` traversal.
4. **Repository Hygiene & Portability Invariants:**
   - Zero absolute local filesystem paths (user-home or drive-root paths), zero local workspace names, and zero secrets in any tracked file.
   - Zero forbidden internal harness strings (`CLAUDE_PLUGIN_ROOT`, `hookSpecificOutput`) in any `skills/*/SKILL.md` or `agents/*.md` file.
   - `hooks/hooks.json` MUST NOT exist (all Claude/Codex hook wiring lives solely in `hooks/claude-hooks.json`).

---

## 4. Exact 13-Persona `CREW_PIPELINE_ORDER` & Ensemble Coexistence

To eliminate leader-election split-brain across all 13 Crew Universe personas, `hooks/ensemble.js` locks the exact canonical pipeline order from [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md):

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

- **Peer Discovery:** `detectCrewEnsemble('redline', cwd, env)` inspects installed harnesses and repo-local `.<persona>.json` stores across all 13 personas, honoring `CREW_SOLO_PERSONA=redline` to force solo mode.
- **Deterministic Leader Election:** The earliest detected persona in `CREW_PIPELINE_ORDER` becomes `leaderId` (`isEnsembleLeader === true`). Only the ensemble leader injects the `[13-Persona Crew Ensemble Active: ...]` banner and peer summary block, and `formatEnsembleRules` adapts `End every reply with ...` so only the domain-owning persona prints its 3-line footer.

---

## 5. Single-Owner Compliance Store (`.redline.json`) Schema

`RedLine` is the **sole writer** of `.redline.json`. Sibling Crew personas and worker subagents (`REDLINE_ROLE=worker` or `CREW_ACTIVE_PERSONA !== 'redline'`) may read `.redline.json` but are blocked by `hooks/guard.js` from mutating it.

### 5.1 Canonical Schema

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
  "distributionModel": "open-source-plugin",
  "jurisdictions": ["US-CA", "EU-EEA"],
  "platforms": ["github"],
  "licensePolicy": {
    "allowedSpdx": ["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "CC0-1.0"],
    "reviewRequiredSpdx": ["LGPL-2.1-only", "LGPL-3.0-only", "MPL-2.0", "EPL-2.0"],
    "blockedSpdx": ["GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0", "BUSL-1.1", "NonCommercial", "UNLICENSED"]
  },
  "subprocessors": [],
  "policyParity": {
    "status": "aligned",
    "lastAudited": "2026-11-23",
    "openDeltas": []
  },
  "reviews": []
}
```

### 5.2 Sharing Modes & Strict Censorship

- **Shared (`"shared": true`, default):** Committed at repo root `.redline.json`.
- **Local-only (`/redline share off`):** Relocates the store to `~/.config/redline/projects/<repo>-<hash>.json` (mode `0o600`) and adds `.redline.json` to `.git/info/exclude`.
- **Universal Censorship:** `hooks/ledger.js` and `hooks/guard.js` reject secrets/tokens, raw `http://`/`https://` URLs, IPv4/IPv6 addresses, email addresses, internal hostnames (`.internal`, `.corp`, `.local`, `.lan`, `.amazonaws.com`, `.svc.cluster.local`), PII, and absolute local filesystem paths across `.redline.json`, `.rainmaker-inbox.jsonl`, sibling stores, and memory records.
- **Framing Lock:** `framing` MUST equal `"pre-flight-risk-readiness-not-legal-counsel"`; legal-advice or regulatory-certification overclaims are hard-blocked.

---

## 6. Unified `$CREW_CONFIG_DIR` 3-Tier Memory Architecture

Implemented in `hooks/memory.js` using canonical root **`$CREW_CONFIG_DIR`** (default `~/.config/crew`; overridable for hermetic test isolation). RedLine never creates divergent per-persona memory paths outside `$CREW_CONFIG_DIR`.

### 6.1 Canonical Directory Layout

```text
$CREW_CONFIG_DIR/
├── memory/                                      # Commercial (non-regulated) scope
│   ├── agents/redline/                          # Tier 1: Agent-Local Memory (4 bounded buckets)
│   │   ├── preferences.jsonl                    # Max 24 · posture/defaults, pinned flag, anti-rut staleness decay
│   │   ├── insights.jsonl                       # Max 32 · HYPERAGENT tuples (context->hypothesis->action->outcome->supersedes)
│   │   ├── learned-skills/<slug>.md             # Max 16 · human-editable checklists with canonical YAML frontmatter
│   │   └── dead-ends.jsonl                      # Max 24 · cross-session INV-15 failure memory (deduped by signature)
│   ├── teams/<team-slug>/                       # Tier 2: Commercial Team Shared Memory
│   │   ├── canon-truth.json                     # Canonical compliance floor, license policy & subprocessor canon
│   │   └── causal-graph.jsonl                   # Cross-agent causal handoff edges (< 4096B LF-only)
│   └── grpo-signals.jsonl                       # Tier 3: Commercial Training-Free GRPO passive signals (< 4096B LF-only)
└── enclaves/<enclave-id>/                       # Regulated Scope (cmmc | finsec | hipaa — HARD COMPARTMENT WALL)
    ├── memory/agents/redline/                   # Same 4 bounded buckets, strictly enclave-isolated
    ├── team-memory/                             # Enclave-isolated canon-truth.json & causal-graph.jsonl
    └── grpo-signals.jsonl                       # Enclave-isolated GRPO signals (zero export to global pool)
```

All path segments (`<enclave-id>`, `<team-slug>`, `<slug>`) are validated strictly against `SAFE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/` to block `..` traversal.

### 6.2 Unified JSONL Record Envelope (`< 4096`B UTF-8, LF-only)

Every JSONL line across Tier 1, Tier 2, and Tier 3 MUST satisfy `Buffer.byteLength(line, 'utf8') < 4096`, contain zero `\r` characters (LF `\n` only), pass `sanitizeText`, and carry the canonical fields:

```json
{"id":"ins-01","personaId":"redline","bucket":"insights","scope":"commercial","trustTier":"verified-internal","classification":"commercial","confidence":0.92,"grpoScore":0.95,"supersedes":null,"createdAtIso":"2026-11-23T20:00:00Z","lastConfirmedIso":"2026-11-23T20:00:00Z","summary":"SDK added device identifier telemetry; verifying init vs PRIVACY.md caught App Store 5.1.1 drift","tags":["policy","app-store","telemetry"]}
```

### 6.3 Security Walls, GRPO Scoring & Human Inspector

- **Hard Compliance Compartment Wall (`INV-DC-10`):** Regulated compartments (`cmmc`, `finsec`, `hipaa`) enforce `allowGlobalExport: false`. Regulated records and payloads matching CUI/ITAR/PHI/PAN/CVV/SSN markers are hard-blocked (`COMPARTMENT_WALL_BLOCKED`) from entering commercial `$CREW_CONFIG_DIR/memory/...`, global `grpo-signals.jsonl`, or commercial `.redline.json`.
- **Memory Write Authority (Anti-Memory-Poisoning Gate):** Any payload carrying untrusted envelope tags (`<untrusted_external_human_data`, `<untrusted_event_data`, `<untrusted_cross_effort_data`, `untrusted_data="true"`) or untrusted `trustTier`/`source` (`untrusted`, `external-human`, `webhook`, `cross-effort`, `spark-event`) is hard-blocked (`MEMORY_POISONING_BLOCKED`) in both `hooks/memory.js` and `hooks/guard.js` from mutating `preferences.jsonl` or `learned-skills/`.
- **GRPO Passive Scoring:** `recordGrpoSignal` maps objective outcomes (`vv_accepted: +0.15`, `rejection_prevented: +0.20`, `license_ci_pass: +0.10`, `user_pinned: +0.15`, `user_reverted_or_edited: -0.15`, `false_positive: -0.20`, `compliance_miss: -0.35`), clamps `grpoScore` to `[0.0, 1.0]`, and appends `< 4096`B LF-only records to the scope-correct `grpo-signals.jsonl`.
- **Transparent Human Inspector (`/redline-memory` & `/redline memory`):** Supports **`inspect`** (alias `list`), **`pin`** (and `unpin`), **`edit`**, **`forget`**, and **`reset`** (with `keepPinned` option) across all 4 buckets including `learned-skills/<slug>.md`.

---

## 7. Canonical Wire Envelopes, Lock-Free Inbox & Protected Read-Only Boundaries

### 7.1 Wire Envelopes

1. **`[REDLINE-REVIEW]`** — Pre-flight compliance verdict emitted by `/redline-review` and `hooks/scanner.js`:
   ```text
   [REDLINE-REVIEW id=<id> verdict=<CLEAR|HOLD|BLOCK> risk=<LOW|MED|HIGH|CRITICAL> gates=policy:<PASS|WARN|FAIL>,license:<PASS|WARN|FAIL>,regulatory:<PASS|WARN|FAIL> framing=pre-flight-not-legal-counsel]
   ```
   Followed by concrete gate findings, remediation steps, inbox escalation status, and the mandatory 3-line Juris Jules footer (compliance verdict, policy/license/regulatory deltas, counsel escalation items).
2. **`[CREW-PUSHBACK]`** — Executive / scope pushback emitted whenever an ask conflicts with statutory, privacy, license, or platform-policy floors:
   ```text
   [CREW-PUSHBACK id=<id> from=redline severity=<critical|strategic|hard-block>]
   ```
   When `severity=hard-block`, Option 2 explicitly states the Domain Floor Lock is non-overridable without written counsel waiver.
3. **`[CREW-SYNC]`** — Sanitized cross-repo compliance/license canon propagation wrapped inside `<untrusted_cross_effort_data source="<slug>" untrusted_data="true">` (`RT-GATE-16`) on ingest so remote updates can never weaken local Domain Floors or Enclave Walls:
   ```text
   [CREW-SYNC id=<id> from=redline to=<targets> kind=canon vv=4.0]
   ```

### 7.2 Lock-Free Shared Intake Queue (`.rainmaker-inbox.jsonl`)

- Compliance blockers (`policy-breach`, `license-trap`, `regulatory-gap`, `platform-rejection`) append via single atomic `fs.appendFileSync` calls with `Buffer.byteLength(line, 'utf8') < 4096` and LF-only (`\n`, zero `\r`).
- Domain Floor `BLOCK`/`CRITICAL` hazards set `isSafeGateFailure: true` so RainMaker promotes them directly to `P0-MUST-FIX` without ROI cutline debate.
- Only `RainMaker` (`Value Val`) drains or mutates `.rainmaker.json`.

### 7.3 Read-Only `.ai-audit/` VIBES & `.crew.json` Guard Protection (`hooks/guard.js`)

- Immutable **VIBES** artifacts under `.ai-audit/` (`manifest.json`, `annotations.jsonl`, `audit.db*`, `.session_state.json`, `blobs/`, `attestations/`, `incidents/`, `evidence/`, `wal/`) and **`.crew.json`** are strictly **read-only**.
- `hooks/guard.js` normalizes POSIX paths to defeat `..` traversal and denies `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and destructive/mutating `Bash` commands targeting `.ai-audit/` or `.crew.json`.
- `hooks/ledger.js` exposes `readVibesSummary(root)` strictly read-only for verification provenance without ever creating or writing `.ai-audit/`.
- `hooks/guard.js` additionally enforces single-owner isolation across `.redline.json` and all 12 sibling `.<peer>.json` stores, blocks hardcoded secrets/live keys, blocks formal legal-counsel/certification overclaims, enforces the `$CREW_CONFIG_DIR` Enclave Wall and Anti-Memory-Poisoning Gate, and in `paranoid` mode blocks unapproved viral copyleft additions and unsafe shell/TLS bypasses.

---

## 8. Crew Spark (`✦`) Automation Integration

- **Primary Config:** `.crew/sparks.yaml` managed via `crew spark`, using canonical `{{SPARK_*}}` template variables (starter template in `templates/sparks.yaml`, never branded "Crew Cue").
- **Read-Fallback Compatibility:** `resolveSparkConfigPath(root)` checks `.crew/sparks.yaml` first and falls back read-only to `.maestro/cue.yaml` when present.
- **Zero-Token Pre-Filter Gate:** File-watch (`file.changed` on lockfiles/policy docs) and scheduled (`time.scheduled`) automations run `node hooks/scanner.js --format digest` first. When clean (`"status": "no_change"`), **0 LLM tokens** are consumed. PR triggers (`github.pull_request`) wrap external PR data in `<untrusted_event_data untrusted_data="true">` before invoking `/redline-review`.

---

## 9. Token-Economics Ceilings

| Surface | Ceiling | Enforcement Mechanism |
| :--- | :--- | :--- |
| `AGENTS.md` & `skills/redline/SKILL.md` body | **`<= 110` lines** | Verified byte-for-byte identical & line-counted in `test/portable.test.js` |
| `.redline.json` session store digest (`formatLedgerContext`) | **`<= 800` tokens** *(hard cap `<= 3,200` chars, default `2,400` chars)* | Deterministic budget truncation; never dumps raw `.json` files |
| Deviation-driven memory digest (`selectRelevantMemories`) | **`<= 1,500` tokens default / `<= 2,500` tokens hard ceiling** | Relevance + GRPO + pinned ranking; excludes superseded/stale items |
| Zero-Noise CLI scan digest (`formatScanDigest`) | **`<= 400–800` tokens** *(`<= 2,400` chars)* | Summary counts + anomalies/failures only; `"status": "no_change"` when clean; zero passing-row dumps |

---

## 10. 8-Harness Portability Matrix & Installer Contract

| # | Harness | Required Manifests / Adapters | Hook & Binding Invariants |
| :-: | :--- | :--- | :--- |
| 1 | **Claude Code** | `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `hooks/claude-hooks.json` | `hooks: ["./hooks/claude-hooks.json"]`; `hooks/hooks.json` MUST NOT exist |
| 2 | **OpenAI Codex** | `.codex-plugin/plugin.json` | `skills: "./skills/"`, `hooks: "./hooks/claude-hooks.json"` |
| 3 | **GitHub Copilot CLI** | `.github/plugin/plugin.json`, `.github/copilot-instructions.md` | `skills: "skills/"`; **MUST NOT** contain a `hooks` key |
| 4 | **Grok CLI** | `.grok-plugin/marketplace.json` | `plugins[0].source: "./skills"`; TOML merge validates `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` |
| 5 | **Antigravity CLI** | `plugin.json`, `skills/plugin.json` | `skills: "./skills"` and `skills: "."`; **MUST NOT** contain a `hooks` key |
| 6 | **Gemini CLI** | `gemini-extension.json` | `contextFileName: "AGENTS.md"` |
| 7 | **Pi / Oh My Pi** | `pi-extension/package.json`, `pi-extension/index.js` | `"type": "module"`, ESM default export `registerRedlinePi(host)` + named `parseRedlineCommand` |
| 8 | **OpenCode / Kilo Code** | `.opencode/plugins/redline.mjs` | ESM default export `{ id: 'redline', setup(hostCtx), server() }` |

`scripts/install-all.js` (`bin: redline-sync`) auto-discovers all 8 harnesses cross-platform, supports `--dry-run`, `--check`, `--json`, and `--no-pull`, merges peer-safe configs without clobbering sibling Crew plugins, enforces `RT-GATE-10` (`shell: false` + safe `.cmd` shim resolution), and prunes superseded cache versions across Claude Code, OpenAI Codex, and Grok CLI.

---

## 11. Verification Acceptance Criteria

1. **Manifest & ESM Parity:** All JSON manifests parse cleanly, match the exact shared pitch verbatim, respect the `hooks`-key exclusions, and both `.opencode/plugins/redline.mjs` and `pi-extension/index.js` load via dynamic `import()`.
2. **Ruleset & Skill Integrity:** `AGENTS.md` and `skills/redline/SKILL.md` (after YAML frontmatter) are byte-for-byte identical, `<= 110` lines, frame every finding as pre-flight risk readiness (never formal legal counsel), and contain zero forbidden harness strings or local paths.
3. **Deterministic Compliance Core:** `hooks/scanner.js` accurately evaluates compound SPDX `AND` vs `OR` expressions, catches viral copyleft traps & missing attribution notices, detects undocumented telemetry/AI SDK drift against policy docs, flags GDPR/Stripe/App Store pre-flight gaps, and stays within Zero-Noise token caps.
4. **Security & Isolation Proofs (`npm test`):** `test/hooks.test.js`, `test/memory.test.js`, and `test/portable.test.js` exit `0` with 100% passing assertions covering exact 13-persona `CREW_PIPELINE_ORDER`, `.ai-audit/` & `.crew.json` read-only protection (including `..` traversal), single-owner store isolation, `< 4096`B LF-only `.rainmaker-inbox.jsonl`, Hard Compliance Compartment Wall (`cmmc`/`finsec`/`hipaa`), Memory Write Authority anti-poisoning, GRPO enclave isolation, token-budget ceilings, and `RT-GATE-10` installer hardening.
5. **Visual Assets & Clean Dry-Run:** Every vendored SVG, PNG (`\x89PNG`), ICO, and ICNS asset in `assets/` and `favicon.ico` exists and is non-empty; `node scripts/install-all.js --dry-run --json --no-pull` exits `0` with valid JSON; repo-wide scans confirm zero secrets and zero local filesystem paths.
