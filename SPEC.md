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
| **Git Commits & Releases** | Subject + bulleted body (changes + verification) + single-line `Crew:` trailer (unless `CREW_GIT_TRAILERS=0` / `"gitTrailers": false`); explicit Markdown release notes (`--notes`/`--notes-file`, never bare `--generate-notes`) |
| **Rigor Levels** | `lite`, `full` *(default)*, `paranoid`, `off` |

**Shared Pitch (used verbatim across `package.json`, all 9 harness manifests — `claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor` — and `README.md`):**

```text
Pre-flight legal, privacy, OSS license, and platform-policy risk readiness that keeps Policies matched to Code, dependencies License-Clean, and launches Regulatory-Ready without ever masquerading as formal legal counsel.
```

---

## 2. Complete Target Repository Layout

Every tracked artifact across all 6 build phases conforms to this exact layout:

```text
RedLine/
├── AGENTS.md                           # Core persona ruleset (<= 110 lines, mirrored verbatim in skills/redline/SKILL.md)
├── CREW_PROTOCOL.md                    # 13-persona interop, §4.5 dynamic registry, wire envelopes, 3-tier memory & Crew Spark contract
├── INSTALL.md                          # Standalone & multi-harness installation guide across all 9 harnesses
├── LICENSE                             # GNU AGPL-3.0-only License
├── README.md                           # Dual-adaptive header, shared pitch, 3 Gates, skills & 9-harness install guide
├── SPEC.md                             # This technical specification
├── package.json                        # Zero-dependency Node >=18 manifest, bin: redline-sync, pi entry, strict files allowlist
├── crew-persona.json                   # §4.5 self-describing persona descriptor (pipelinePriority: 110, 9-harness installerTargets)
├── plugin.json                         # Antigravity CLI root manifest (skills: "./skills", agents: "./agents", NO hooks key; skills/plugin.json MUST NOT exist)
├── gemini-extension.json               # Gemini CLI manifest (contextFileName: "AGENTS.md")
├── .redline.json                       # Sanitized single-owner compliance store (shared: true by default)
├── .gitignore                          # Excludes local scratch, logs, node_modules, coverage, env files
├── favicon.ico                         # Multi-resolution (16/32/48) ICO brand mark
├── .claude-plugin/
│   ├── plugin.json                     # Claude Code manifest (hooks: ["./hooks/claude-hooks.json"])
│   └── marketplace.json                # Claude Code marketplace catalog
├── .codex-plugin/
│   └── plugin.json                     # OpenAI Codex manifest (skills: "./skills/", MUST NOT define a "hooks" key)
├── .cursor-plugin/
│   ├── plugin.json                     # Cursor manifest (rules, skills, agents, hooks: "./hooks/cursor-hooks.json")
│   └── marketplace.json                # Cursor marketplace catalog (plugins[0].source: "./")
├── .crew/
│   ├── sparks.example.yaml             # Example Crew Spark (.crew/sparks.yaml) workflow configuration
│   └── universe-links.json             # Repo-safe Crew Universe topology manifest (zero secrets/URLs/local paths)
├── .github/
│   ├── copilot-instructions.md         # GitHub Copilot concise adapter pointing to AGENTS.md & skills/
│   ├── plugin/
│   │   └── plugin.json                 # GitHub Copilot CLI manifest (skills: "skills/", NO hooks key)
│   └── workflows/
│       └── ci.yml                      # Automated CI test & hygiene workflow
├── .grok-plugin/
│   └── marketplace.json                # Grok CLI marketplace manifest (plugins[0].source: "./")
├── .opencode/
│   └── plugins/
│       └── redline.mjs                 # OpenCode / Kilo Code native ESM adapter (setup + server)
├── pi-extension/
│   ├── package.json                    # { "type": "module" }
│   └── index.js                        # Pi / Oh My Pi native ESM extension (commands, status strip, context hooks)
├── rules/
│   └── redline.mdc                     # Cursor MDC ruleset adapter pointing to AGENTS.md & skills/
├── lib/
│   └── fs-safe.js                      # Fail-closed O_NOFOLLOW symlink checks, bounded reads, atomic writes/appends & staged dir swaps
├── agents/
│   ├── redline.md                      # Full Juris Jules subagent definition (maxTurns: 500)
│   └── redline-auditor.md              # Read-only compliance, license & policy-parity auditor subagent (maxTurns: 500)
├── skills/                             # NOTE: skills/plugin.json MUST NOT exist (root plugin.json is canonical)
│   ├── redline/
│   │   ├── SKILL.md                    # Core skill (body byte-for-byte identical to AGENTS.md, <= 110 lines)
│   │   └── agents/openai.yaml          # Codex/OpenAI skill UI metadata
│   ├── redline-policy/
│   │   ├── SKILL.md                    # Branch 1: Policy-Matches-Code auditor
│   │   └── agents/openai.yaml          # Codex/OpenAI skill UI metadata
│   ├── redline-license/
│   │   ├── SKILL.md                    # Branch 2: OSS SPDX & attribution hygiene scanner
│   │   └── agents/openai.yaml          # Codex/OpenAI skill UI metadata
│   ├── redline-regulatory/
│   │   ├── SKILL.md                    # Branch 3: GDPR/CCPA & App Store / Play / Stripe pre-flight auditor
│   │   └── agents/openai.yaml          # Codex/OpenAI skill UI metadata
│   ├── redline-review/
│   │   ├── SKILL.md                    # Wire emitter ([REDLINE-REVIEW], [CREW-PUSHBACK], [CREW-SYNC])
│   │   └── agents/openai.yaml          # Codex/OpenAI skill UI metadata
│   └── redline-memory/
│       ├── SKILL.md                    # Unified $CREW_CONFIG_DIR 3-Tier Memory inspector
│       └── agents/openai.yaml          # Codex/OpenAI skill UI metadata
├── hooks/
│   ├── activation.js                   # Standalone silent-standby, one-shot, /redline on, and /crew on coordinator
│   ├── claude-hooks.json               # Claude Code SessionStart, SubagentStart, UserPromptSubmit, PreToolUse wiring (NO hooks/hooks.json)
│   ├── cursor-adapter.js               # Cursor hook bridge normalizing Cursor payloads to RedLine hooks
│   ├── cursor-hooks.json               # Cursor sessionStart, subagentStart, beforeSubmitPrompt, preToolUse wiring
│   ├── lib.js                          # Shared config, levels, personas, session state, stdin/stdout helpers, rules()
│   ├── ensemble.js                     # Canonical 13-persona order, §4.5 dynamic registry discovery, Layer 2 harness scoping & leader election
│   ├── ledger.js                       # Single-owner .redline.json, censorship, safe inbox appends, wire builders, VIBES & Spark readers
│   ├── scanner.js                      # Zero-Noise SPDX, policy-vs-code, and regulatory/platform scanners + CLI
│   ├── memory.js                       # Canonical $CREW_CONFIG_DIR 3-Tier Memory, Enclave Wall, anti-poisoning & GRPO
│   ├── guard.js                        # Cross-harness PreToolUse guard (.ai-audit/.crew.json RO, symlink closure, single-owner, secrets, unsafe shell/code, overclaims, enclave)
│   ├── prompt.js                       # UserPromptSubmit command router (/redline, /jules, /crew, /redline-memory)
│   ├── session-start.js                # SessionStart compact store + deviation-driven memory injector (silent in standby)
│   ├── subagent-start.js               # SubagentStart compliance floor & compact context propagator
│   └── tooling.js                      # Tri-state SlopTimize (`st`) and CrewGraph (`crew-graph`) graph-navigation runtime policy & Option A ownership handoff
├── templates/
│   └── sparks.yaml                     # Starter Crew Spark (.crew/sparks.yaml) automation template
├── scripts/
│   ├── antigravity-mode.js             # Reversible Antigravity 1x skills (default) vs 4x agents mode & manifest sync
│   ├── build-assets.mjs                # Dual Adaptive portrait-derived visual brand asset generator (zero illustrative icons)
│   ├── codex-config.js                 # Safe Codex config.toml legacy subagent migration via codex app-server
│   ├── cursor-sync.js                  # Hermetic Cursor plugin, rules, skills, agents & ~/.cursor/hooks.json sync
│   └── install-all.js                  # Hermetic RT-GATE-10 cross-platform 9-harness installer, registry publisher & cache pruner
├── assets/
│   ├── logo.svg (540×132), logo.png (1024×1024), logo-dark.svg (540×132), logo-dark.png (1024×1024)
│   ├── hero-dual.png (1600×760), hero-dual-dark.png (1600×760)
│   ├── julian.svg (512×512), julian.png (1024×1024), julian-dark.svg (512×512), julian-dark.png, julian-sticker.png (1024×1024)
│   ├── julia.svg (512×512), julia.png (1024×1024), julia-dark.svg (512×512), julia-dark.png, julia-sticker.png (1024×1024)
│   ├── badge.svg (640×46), badge.png (912×56), badge-dark.svg (640×46), badge-dark.png (912×56)
│   ├── badge-julia.svg (640×46), badge-julia.png (912×56), badge-julia-dark.svg (640×46), badge-julia-dark.png (912×56)
│   ├── seal.svg (660×316), seal.png (660×316), seal-dark.svg (660×316), seal-dark.png (660×316)
│   ├── seal-julia.svg (660×316), seal-julia.png (660×316), seal-julia-dark.svg (660×316), seal-julia-dark.png (660×316)
│   └── icons/
│       ├── favicon-16x16.png, favicon-32x32.png, favicon-48x48.png
│       ├── apple-touch-icon.png, icon-192.png, icon-512.png, icon-1024.png
│       ├── icon-julian-512.png (512×512), icon-julia-512.png (512×512)
│       └── redline.icns
└── test/                               # 11 test files, 81 tests (`npm test`)
    ├── activation.test.js              # Standalone silent standby, one-shot, /redline on & /crew on activation tests
    ├── antigravity-mode.test.js        # Antigravity 1x skills vs 4x agents mode, manifest sync & symlink rejection tests
    ├── assets-xml.test.js              # SVG XML well-formedness & brand asset integrity tests
    ├── codex-marketplace.test.js       # Codex plugin/marketplace sync & codex-config.js migration tests
    ├── cursor.test.js                  # Cursor manifest, cursor-adapter.js & cursor-sync.js tests
    ├── fs-safe.test.js                 # lib/fs-safe.js O_NOFOLLOW, bounded reads, atomic writes/appends & staged swap tests
    ├── graph-navigation.test.js        # hooks/tooling.js SlopTimize & CrewGraph (`crew-graph`) tri-state policy & ownership handoff tests
    ├── hooks.test.js                   # Hooks core, ensemble/§4.5 registry, ledger, scanner, guard, prompt & lifecycle tests
    ├── installer-hardening.test.js     # RT-GATE-10, symlink safety, cache pruning & installer hardening tests
    ├── memory.test.js                  # $CREW_CONFIG_DIR 3-Tier Memory, Enclave Wall, anti-poisoning, GRPO & cap tests
    └── portable.test.js                # 9-harness parity, ESM imports, assets, Crew Spark, installer & path hygiene tests
```

---

## 3. Zero-Dependency Node `>=18` Runtime Contract

1. **Zero External Dependencies:** All hooks, scanners, memory engines, asset builders, installers, and tests run strictly on Node.js `>=18` built-in modules (`node:fs`, `node:os`, `node:path`, `node:crypto`, `node:child_process`, `node:module`, `node:url`, `node:zlib`, `node:test`, `node:assert/strict`). No `node_modules/` installation is ever required.
2. **Fail-Closed Filesystem Safety (`lib/fs-safe.js`) & Least-Privilege Modes:** All hook and installer filesystem I/O routes through `lib/fs-safe.js`:
   - Rejects symlinks across ancestors, targets, and destination trees (`O_NOFOLLOW` + `lstatSync`; allowing macOS verified system root symlinks `/var`, `/tmp`, `/etc` only as exact top-level ancestors).
   - Enforces bounded 1 MiB regular-file reads (`readRegularFileSafe`, `readJsonObjectSafe` with `fstatSync` + streaming read cap).
   - Writes state files, local configs, and JSON stores via `atomicWriteFileSafe()` using exclusive `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` temp files, `fsyncSync`, and atomic `fs.renameSync` replacement (local config/state directories use mode `0o700` and sensitive files use mode `0o600`).
   - Appends JSONL logs via `appendFileSafe()` using `O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW` + `fstatSync` regular-file verification + `fsyncSync`.
   - Performs directory replacements via `stageAndSwapDirSafe()` with private sibling staging and backup rollback on swap failure.
3. **Hardened Subprocess Execution (`RT-GATE-10`):** Child processes always execute with `shell: false` and a scrubbed environment (`scrubChildEnv` removing `NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `GIT_SSH_COMMAND`, etc.). Windows `.cmd`/`.bat` shims resolve safely to contained Node scripts run through `process.execPath` with strict rejection of control characters, shell metacharacters, trailing dots/spaces, and `..` traversal.
4. **Repository Hygiene & Portability Invariants:**
   - Zero absolute local filesystem paths (user-home or drive-root paths), zero local workspace names, and zero secrets in any tracked file.
   - Zero forbidden internal harness strings (`CLAUDE_PLUGIN_ROOT`, `hookSpecificOutput`) in any `skills/*/SKILL.md` or `agents/*.md` file.
   - Every `agents/*.md` subagent definition meets CrewFlashMob v0.8.8 turn-cap floors (`maxTurns >= 500` for primary/worker agents and `maxTurns >= 350` for read-only auditors/verifiers/reviewers, with both `redline.md` and `redline-auditor.md` pinned at `maxTurns: 500` to match `hardMax = 500` so static frontmatter never truncates work-volume-anchored turn budgets) and zero soft tool-call caps appear in `agents/*.md` or `skills/*/SKILL.md`.
   - `hooks/hooks.json` MUST NOT exist; Claude Code hook wiring lives in `hooks/claude-hooks.json` (`.claude-plugin/plugin.json`), Cursor hook wiring lives in `hooks/cursor-hooks.json` (`.cursor-plugin/plugin.json`), and `plugin.json`, `.codex-plugin/plugin.json`, and `.github/plugin/plugin.json` MUST NOT define a `"hooks"` key.
   - `skills/plugin.json` MUST NOT exist (verified by `test/portable.test.js`); root `plugin.json` (`skills: "./skills"`, `agents: "./agents"`, no `hooks` key) is canonical.

---

## 4. Standby Activation, §4.5 Dynamic Registry & Ensemble Coexistence

### 4.1 Standalone Silent Standby Activation (`hooks/activation.js`)

In standalone mode, RedLine defaults to **silent standby** (**0 bytes** emitted on `SessionStart`, ordinary prompts, generic utility/sibling subagents, and `PreToolUse` guard) until explicitly activated via:

1. **One-Shot Task:** `/redline <prompt>` (or `/jules <prompt>`) activates RedLine and its guard for that single turn only; the next ordinary prompt returns to standby.
2. **Single-Persona Session Enable:** `/redline on|enable|lite|full|paranoid` keeps RedLine active for the session (disable with `/redline off`).
3. **Whole-Crew Relevance-Gated Mode:** `/crew on|enable|lite|full|paranoid` activates lazy relevance-gated loading across installed Crew personas (hydrating each persona once when a prompt matches its domain; disable with `/crew off`).
4. **Explicit Environment Opt-In:** `CREW_ACTIVE_PERSONA=redline`, `CREW_SOLO_PERSONA=redline`, `CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, `REDLINE_LEVEL=lite|full|paranoid|ultra`, or `REDLINE_AUTO_ACTIVATE=1`.

### 4.2 Canonical 13-Persona Fallback Order, §4.5 Dynamic Registry & Layer 2 Scoping (`hooks/ensemble.js`)

To eliminate leader-election split-brain across the 13 core Crew Universe personas and any dynamically registered 14th+ personas, `hooks/ensemble.js` locks the canonical 13-persona fallback order (`headhoncho:10` .. `dealmaker:130`) from [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md):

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

- **§4.5 Dynamic Persona Discovery (`$CREW_CONFIG_DIR/registry/personas/*.json`):** `loadRegisteredPersonas(env)` reads drop-in persona descriptors and merges them with the built-in 13-persona fallback map, sorting deterministically by `(pipelinePriority ASC, id ASC)`. On load, `readSafeDescriptorFile` and `validatePersonaDescriptor` enforce anti-hijack invariants:
  - Rejects symlinks (`lstatSync` + `O_NOFOLLOW`), non-regular files, files `> 32,768` bytes, NUL bytes, secrets/URLs/local paths (including escaped/Base64 variants), invalid JSON, prototype-pollution keys (`__proto__`, `constructor`, `prototype`), invalid IDs (`^[a-z][a-z0-9-]{1,47}$`), reserved IDs (`crew`, `ai-audit`, `rainmaker-inbox`, `git`, `env`), and any `storeFile !== "." + id + ".json"`.
  - Clamps any non-core/unsigned descriptor (`kind !== "universal"` or `id` outside the 13 official core IDs) whose `pipelinePriority < 200` to `200`, and prevents core personas from lowering priority below canonical rank.
- **Layer 2 (`<1 ms`) Runtime Harness Scoping (`detectHarness`):** Pure environment inspection (zero filesystem reads, zero subprocesses) detects the active harness (`CREW_HARNESS` override or harness env markers for all 9 harnesses + `crew`). When running inside a detected harness whose root exists (or when `CREW_HARNESS` is explicitly set), `detectCrewEnsemble('redline', cwd, env)` scans only that harness's config/plugin directory plus workspace `.<persona>.json` stores and `$CREW_CONFIG_DIR/registry/personas/` rather than stat'ing all 9 harnesses. Honors `CREW_SOLO_PERSONA=redline` to force solo mode.
- **Deterministic Leader Election:** The earliest detected persona in the merged `peerOrder` becomes `leaderId` (`isEnsembleLeader === true`). Only the ensemble leader injects the ensemble banner and peer summary block, and `formatEnsembleRules` adapts `End every reply with ...` so only the domain-owning persona prints its 3-line footer.

---

## 5. Single-Owner Compliance Store (`.redline.json`) Schema

`RedLine` is the **sole writer** of `.redline.json`. Sibling Crew personas and worker subagents (`REDLINE_ROLE=worker` or `CREW_ACTIVE_PERSONA` set to another persona) may read `.redline.json` but are blocked by `hooks/guard.js` from mutating it. Conversely, `hooks/guard.js` unconditionally blocks mutations to all 12 core sibling `.<peer>.json` stores plus any dynamically registered 14th+ persona stores resolved via `resolveSiblingStoreFiles(env)` (even when `CREW_ACTIVE_PERSONA` is unset).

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

- Compliance blockers (`policy-breach`, `license-trap`, `regulatory-gap`, `platform-rejection`) append via `appendFileSafe()` from `lib/fs-safe.js` (`O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW` + `fstatSync` regular-file verification + `fsyncSync`) with `Buffer.byteLength(line, 'utf8') < 4096` and LF-only (`\n`, zero `\r`).
- Domain Floor `BLOCK`/`CRITICAL` hazards set `isSafeGateFailure: true` so RainMaker promotes them directly to `P0-MUST-FIX` without ROI cutline debate.
- Only `RainMaker` (`Value Val`) drains or mutates `.rainmaker.json`.

### 7.3 Read-Only `.ai-audit/` VIBES & `.crew.json` Guard Protection (`hooks/guard.js`)

- Immutable **VIBES** artifacts under `.ai-audit/` (`manifest.json`, `annotations.jsonl`, `audit.db*`, `.session_state.json`, `blobs/`, `attestations/`, `incidents/`, `evidence/`, `wal/`) and **`.crew.json`** are strictly **read-only**.
- `hooks/guard.js` covers cross-harness file tools (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `write_file`, `edit_file`, `create_file`, `search_replace`, `apply_patch`, `patch_file`) and shell tools (`Bash`, `shell`, `run_command`, `run_terminal_command`, `terminal`, `exec_command`, `shell_command`), normalizes POSIX paths to defeat `..` traversal, and enforces symlink closure via `fs.realpathSync` (with nearest-ancestor fallback) plus `ln`/`ln -s` source argument inspection (`EL-01`) so writes or links targeting `.ai-audit/` or `.crew.json` are denied.
- `hooks/ledger.js` exposes `readVibesSummary(root)` strictly read-only for verification provenance without ever creating or writing `.ai-audit/`.
- `hooks/guard.js` additionally enforces unconditional single-owner sibling isolation across all 12 core + dynamically registered 14th+ persona stores via `resolveSiblingStoreFiles(env)` (and `.redline.json` owner isolation), blocks hardcoded secrets/live keys, blocks formal legal-counsel/certification overclaims, enforces the `$CREW_CONFIG_DIR` Enclave Wall and Anti-Memory-Poisoning Gate, and enforces `GENERIC_SECRET`, `UNSAFE_SHELL` (piped `curl|sh`, disabled TLS, `chmod 777`, `git --no-verify`), and `UNSAFE_CODE` (disabled TLS verification) at **default `full` level** (`EL-04`). Unapproved viral copyleft license additions in `package.json`/`.redline.json` (without `reviewOverride`) are gated on `paranoid` mode or `REDLINE_STRICT_LICENSES=1`.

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

## 10. 9-Harness Portability Matrix & Installer Contract

| # | Harness | Required Manifests / Adapters | Hook & Binding Invariants |
| :-: | :--- | :--- | :--- |
| 1 | **Claude Code** (`claude`) | `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `hooks/claude-hooks.json` | `hooks: ["./hooks/claude-hooks.json"]`; `hooks/hooks.json` MUST NOT exist |
| 2 | **OpenAI Codex** (`codex`) | `.codex-plugin/plugin.json`, `skills/*/agents/openai.yaml`, `scripts/codex-config.js` | `skills: "./skills/"`; **MUST NOT** contain a `hooks` key (Codex `plugin_hooks` removed); `scripts/codex-config.js` migrates legacy `config.toml` safely via `codex app-server` |
| 3 | **GitHub Copilot CLI** (`copilot`) | `.github/plugin/plugin.json`, `.github/copilot-instructions.md` | `skills: "skills/"`; **MUST NOT** contain a `hooks` key |
| 4 | **Grok CLI** (`grok`) | `.grok-plugin/marketplace.json` | `plugins[0].source: "./"`; TOML merge validates `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` |
| 5 | **Antigravity CLI** (`antigravity`) | `plugin.json`, `scripts/antigravity-mode.js` | Root `plugin.json` (`skills: "./skills"`, `agents: "./agents"`); **MUST NOT** contain a `hooks` key; `skills/plugin.json` MUST NOT exist; `scripts/antigravity-mode.js` manages default 1× `skills` mode (`agents/` → `agents.disabled/`, strips dangling `"agents"` from `plugin.json` & `.cursor-plugin/plugin.json`) vs reversible 4× `agents` mode |
| 6 | **Gemini CLI** (`gemini`) | `gemini-extension.json` | `contextFileName: "AGENTS.md"` |
| 7 | **Pi / Oh My Pi** (`pi`) | `pi-extension/package.json`, `pi-extension/index.js` | `"type": "module"`, ESM default export `registerRedlinePi(host)` + named `parseRedlineCommand` |
| 8 | **OpenCode / Kilo Code** (`opencode`) | `.opencode/plugins/redline.mjs` | ESM default export `{ id: 'redline', setup(hostCtx), server() }` |
| 9 | **Cursor** (`cursor`) | `.cursor-plugin/plugin.json`, `.cursor-plugin/marketplace.json`, `rules/redline.mdc`, `hooks/cursor-hooks.json`, `hooks/cursor-adapter.js`, `scripts/cursor-sync.js` | `hooks: "./hooks/cursor-hooks.json"`, `rules: "./rules"`, `skills: "./skills"`, `agents: "./agents"`; `scripts/cursor-sync.js` merges `~/.cursor/hooks.json` idempotently without clobbering sibling personas |

`scripts/install-all.js` (`bin: redline-sync`) auto-discovers all 9 harnesses cross-platform and supports:

- **Flags & Defaults:** `--dry-run`, `--check`, `--json`, `--pull` *(OFF by default — explicit opt-in guarded fast-forward pull)* / `--no-pull`, `--harness <id[,id...]>` / `--harnesses` *(repeatable or CSV selective targeting across `claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`)*, `--antigravity-mode=<skills|agents>` (`--antigravity-skills` / `--antigravity-agents`, default 1× `skills`), `--sloptimize[=auto|enabled|disabled]` / `--no-sloptimize`, and `--graph-nav[=auto|enabled|disabled]` / `--no-graph-nav` *(persisted via `hooks/tooling.js`)*.
- **Hardening, Migration & Registry Publication:** Enforces `RT-GATE-10` (`shell: false`, scrubbed env, safe Windows `.cmd` shim containment), uses `lib/fs-safe.js` `O_NOFOLLOW` staged atomic directory swaps, runs `scripts/codex-config.js` when migrating legacy Codex `config.toml`, merges peer-safe configs without clobbering sibling Crew plugins, prunes superseded cache versions across Claude Code, OpenAI Codex, and Grok CLI, and atomically publishes RedLine's §4.5 presence descriptor to `$CREW_CONFIG_DIR/registry/personas/redline.json` plus a `< 4096`B LF-only event line in `$CREW_CONFIG_DIR/registry/presence.jsonl` (zero writes on `--dry-run`).

---

## 11. Verification Acceptance Criteria

1. **Manifest & ESM Parity:** All 9 harness JSON manifests parse cleanly, match the exact shared pitch verbatim, respect the `hooks`-key and forbidden-file (`hooks/hooks.json`, `skills/plugin.json`) exclusions, and both `.opencode/plugins/redline.mjs` and `pi-extension/index.js` load via dynamic `import()`.
2. **Ruleset & Skill Integrity:** `AGENTS.md` and `skills/redline/SKILL.md` (after YAML frontmatter) are byte-for-byte identical, `<= 110` lines, frame every finding as pre-flight risk readiness (never formal legal counsel), and contain zero forbidden harness strings or local paths.
3. **Deterministic Compliance Core:** `hooks/scanner.js` accurately evaluates compound SPDX `AND` vs `OR` expressions, catches viral copyleft traps & missing attribution notices, detects undocumented telemetry/AI SDK drift against policy docs, flags GDPR/Stripe/App Store pre-flight gaps, and stays within Zero-Noise token caps.
4. **Security & Isolation Proofs (`npm test` — 11 test files, 81 tests):** `test/activation.test.js`, `test/antigravity-mode.test.js`, `test/assets-xml.test.js`, `test/codex-marketplace.test.js`, `test/cursor.test.js`, `test/fs-safe.test.js`, `test/graph-navigation.test.js`, `test/hooks.test.js`, `test/installer-hardening.test.js`, `test/memory.test.js`, and `test/portable.test.js` exit `0` with 100% passing assertions covering standalone silent standby activation, Antigravity 1×/4× mode switching, `lib/fs-safe.js` `O_NOFOLLOW` primitives, §4.5 dynamic persona registry & Layer 2 harness scoping, `.ai-audit/` & `.crew.json` read-only protection (including `..` traversal and `EL-01` symlink closure), unconditional single-owner sibling store isolation, default-`full` `EL-04` secret/unsafe-shell/TLS blocking, `< 4096`B LF-only `.rainmaker-inbox.jsonl`, Hard Compliance Compartment Wall (`cmmc`/`finsec`/`hipaa`), Memory Write Authority anti-poisoning, GRPO enclave isolation, token-budget ceilings, tooling policy (`hooks/tooling.js`), Cursor/Codex sync, and `RT-GATE-10` installer hardening.
5. **Visual Assets & Clean Dry-Run:** Every vendored SVG, PNG (`\x89PNG`), ICO, and ICNS asset in `assets/` and `favicon.ico` exists and is non-empty; `node scripts/install-all.js --dry-run --json --no-pull` exits `0` with valid JSON; repo-wide scans confirm zero secrets and zero local filesystem paths.
