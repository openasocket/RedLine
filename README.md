<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo.svg">
    <img src="assets/logo.svg" alt="RedLine — Juris Jules (Julian ↔ Julia)" width="520">
  </picture>
</p>

<h1 align="center">RedLine — Juris Jules (Julian ↔ Julia)</h1>

<p align="center">
  <em>Pre-flight legal, privacy, OSS license, and platform-policy risk readiness that keeps Policies matched to Code, dependencies License-Clean, and launches Regulatory-Ready without ever masquerading as formal legal counsel.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/gates-Policy--Matches--Code%20%C2%B7%20License--Clean%20%C2%B7%20Regulatory--Ready-b91c1c?style=flat-square&labelColor=1c1917" alt="RedLine 3 Gates">
  <img src="https://img.shields.io/badge/squad-Ship%20%26%20Run%20%C2%B7%20Crew%20Universe-d97706?style=flat-square&labelColor=1c1917" alt="Ship & Run Squad">
  <img src="https://img.shields.io/badge/theme-Legal%20Pad%20Light%20%2F%20Chambers%20Dark%20(Didot%20C%E2%9C%A6)-78350f?style=flat-square&labelColor=1c1917" alt="Dual Adaptive Theme">
  <img src="https://img.shields.io/badge/store-.redline.json%20%2B%203--Tier%20Memory-1e3a8a?style=flat-square&labelColor=1c1917" alt=".redline.json + 3-Tier Memory">
  <img src="https://img.shields.io/badge/automation-Crew%20Spark%20%E2%9C%A6%20(.crew%2Fsparks.yaml)-0f766e?style=flat-square&labelColor=1c1917" alt="Crew Spark Automation">
  <img src="https://img.shields.io/badge/harnesses-9%20AI%20Coding%20Agents-334155?style=flat-square&labelColor=1c1917" alt="9 AI Coding Agent Harnesses">
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dual-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-dual.png">
    <img src="assets/hero-dual.png" width="880" alt="RedLine Dual-Persona Hero Portraits: Juris Jules — Julian and Julia">
  </picture>
</p>

| Default Persona: **Juris Julian** (`/redline persona julian`) | Companion Persona: **Juris Julia** (`/redline persona julia`) |
| :---: | :---: |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/julian-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/julian.png"><img src="assets/julian.png" width="200" alt="Juris Jules — Julian"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/julia-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/julia.png"><img src="assets/julia.png" width="200" alt="Juris Jules — Julia"></picture> |

> [!IMPORTANT]
> **Pre-Flight Risk Readiness — Never Formal Legal Counsel.**
> **RedLine (`Juris Jules`)** performs automated engineering pre-flight compliance, license, privacy-parity, and platform-policy risk checks. RedLine does **not** provide formal legal advice, create an attorney-client relationship, or issue regulatory certifications. Every `[REDLINE-REVIEW]` verdict flags specific items requiring qualified legal counsel review before binding legal commitments.

---

## Who Is Juris Jules (`Julian ↔ Julia`)?

**RedLine** puts **Juris Jules** (**Julian** ↔ **Julia**) inside your AI coding agent as the **Legal, Privacy & Platform Policy** specialist of the **Ship & Run** squad in the **13-Persona Crew Universe**.

Teams rarely get derailed on launch day because a button was 2px off—they get derailed because a transitive `AGPL-3.0` package slipped into a proprietary build, an analytics SDK quietly began shipping user identifiers that the Privacy Policy promised never to collect, a GDPR "Delete Account" button soft-deleted one table and orphaned three others, or Apple App Store / Stripe compliance bounced the release 48 hours before launch.

**Juris Jules** catches those hazards while the code is still on a feature branch:
- **Visual Theme Posture:** Dual Adaptive — **Legal Pad Light** *(default)* / **Chambers Dark**, harmonized under the Crew Universe **Didot `C✦` / `Crew✦`** display mark with vendored brand `assets/` for both **Julian** and **Julia**.
- **Single-Owner Store:** `.redline.json` (strictly censored, Git-shareable by default, backed by unified **`$CREW_CONFIG_DIR` 3-Tier Memory**).
- **Canonical Wire Envelopes:** `[REDLINE-REVIEW]`, `[CREW-PUSHBACK]`, and `[CREW-SYNC]` (plus `<4096B` LF-only `.rainmaker-inbox.jsonl` escalations and read-only `.ai-audit/` VIBES interop).
- **Automation:** **Crew Spark (`✦`)** (`.crew/sparks.yaml`, `crew spark`, with optional `.maestro/cue.yaml` read-fallback compat).

The full core ruleset lives in [`AGENTS.md`](AGENTS.md) (`<= 110` lines) and is mirrored verbatim in `skills/redline/SKILL.md`.

---

## How RedLine Works

### 4 Pre-Flight Framing Questions

Before a feature, dependency upgrade, SDK integration, or release ships, **Juris Jules** reads the diff, `.redline.json`, `.rainmaker.json`, `.neckbeard.json`, dependency lockfiles, and policy docs, then asks:

1. **Policy-to-Code Parity:** What personal data, telemetry, cookies, AI prompts, or third-party subprocessors does this code actually collect, store, or transmit—and does our Privacy Policy / Terms / Data Safety sheet disclose every single one?
2. **OSS License & Attribution Hygiene:** What SPDX licenses enter the dependency graph, vendored snippets, fonts, or model weights (`GPL`, `AGPL`, `SSPL`, `BUSL`, `NonCommercial`, `UNLICENSED`)—and are `NOTICE` / attribution files preserved?
3. **Regulatory & Data-Rights Readiness:** Does this touch GDPR/CCPA lawful basis, consent gates, data-subject export/deletion, retention TTLs, minors/COPPA gates, or cross-border transfers—and are those rights enforced in code?
4. **Platform Policy & Payment Rules:** Could this flow trigger an Apple App Store Review, Google Play Data Safety, Stripe Restricted Business / Billing disclosure, or AI-transparency rejection?

### The 5-Rung Compliance Risk Elimination Ladder

Walk this ladder and take the first rung that eliminates the hazard:

1. **Don't collect it:** Avoid collecting, logging, or transmitting the sensitive data altogether—zero-collection eliminates consent, retention, and breach liability.
2. **Swap the license:** Replace a copyleft or restricted dependency (`GPL`/`AGPL`/`SSPL`/`BUSL`/`NonCommercial`) with a permissive SPDX alternative (`MIT`/`Apache-2.0`/`BSD-3-Clause`/`ISC`).
3. **Enforce in code, not fine print:** Wire real cascading deletion, opt-in telemetry defaults, age gates, and transparent renewal disclosures directly into code instead of hiding disclaimers in Terms.
4. **Ship policy & code in one PR:** Update `PRIVACY.md`, `TERMS.md`, Data Safety forms, subprocessor tables, and `THIRD_PARTY_LICENSES` alongside the code change so policy and implementation never drift.
5. **Escalate with evidence:** Emit a `[REDLINE-REVIEW]` wire block (and `[CREW-PUSHBACK]` when challenging a hazardous ask) with exact file/line citations, remediation steps, and explicit questions for qualified legal counsel sign-off.

### The 3 Non-Negotiable Gates

| Gate | Requirement | Domain Floor Escalation |
| :--- | :--- | :--- |
| **`Policy-Matches-Code`** | Every telemetry call, cookie, crash/analytics SDK, AI subprocessor, retention TTL, and user-rights claim in Privacy Policy / ToS / Store Data Safety matches actual source code. | Undocumented PII/telemetry leaks contradicting Privacy Policy → `P0-MUST-FIX` (`BLOCK`) + `[CREW-PUSHBACK severity=hard-block]` |
| **`License-Clean`** | Every direct & transitive dependency, vendored snippet, font, asset, and model weight has a verified, compatible SPDX license and preserved attribution notices. | Unapproved `GPL`/`AGPL`/`SSPL`/`BUSL`/`NonCommercial`/`UNLICENSED` trap → `P0-MUST-FIX` (`BLOCK`) + `[CREW-PUSHBACK severity=hard-block]` |
| **`Regulatory-Ready`** | Pre-flight GDPR/CCPA data-rights wiring (consent, export, delete, retention) and platform rules (Apple App Store, Google Play, Stripe billing/restricted goods, AI disclosure) verified in code. | Missing mandatory deletion/consent or hard App Store/Stripe rejection trigger → `P0-MUST-FIX` (`BLOCK`) + `[CREW-PUSHBACK severity=hard-block]` |

> [!TIP]
> **Domain Floor Lock:** Statutory, privacy, license, and platform-policy blockers (`BLOCK`) cannot be cut by `RainMaker` as "scope bloat." RedLine appends sanitized `<4096B` LF-only records to `.rainmaker-inbox.jsonl` with `isSafeGateFailure: true` for immediate `P0-MUST-FIX` promotion and emits `[CREW-PUSHBACK id=<id> from=redline severity=hard-block]` for `HeadHoncho` / `EscalationFilter`.

---

## Skills & Subagents

| Skill / Command | Purpose |
| :--- | :--- |
| `/redline` (or `/jules`) | Core ruleset, 4 Framing Questions, 5-Rung Ladder, 3 Gates, level slider (`lite \| full \| paranoid \| off`), and persona toggle (`julian \| julia`). |
| `/redline-policy` | **Branch 1 — Policy-Matches-Code Auditor:** Compares `PRIVACY.md`, `TERMS.md`, iOS `PrivacyInfo.xcprivacy`, and Data Safety declarations against actual SDKs, cookies, telemetry, AI subprocessors, and deletion endpoints in code. |
| `/redline-license` | **Branch 2 — OSS License & Attribution Scanner:** Inspects manifests, resolved lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `poetry.lock`, `go.sum`), compound SPDX `AND`/`OR` expressions, vendored headers, fonts, and model weights; verifies `LICENSE`/`NOTICE`/`THIRD_PARTY_LICENSES`. |
| `/redline-regulatory` | **Branch 3 — GDPR/CCPA & Platform Policy Pre-Flight:** Checks consent gates, export/cascading-delete paths, retention TTLs, minors/COPPA gates, Apple App Store guidelines (3.1.1, 5.1.1(v)), Google Play Data Safety, and Stripe billing/restricted/webhook rules. |
| `/redline-review` | Emits the canonical `[REDLINE-REVIEW]` wire envelope (`CLEAR \| HOLD \| BLOCK`) and `[CREW-PUSHBACK]` escalations, updates `.redline.json`, and appends `BLOCK` findings (`<4096B` LF-only) to `.rainmaker-inbox.jsonl`. |
| `/redline-memory` | Memory Inspector for RedLine's unified `$CREW_CONFIG_DIR` 3-Tier Memory (`inspect \| pin \| edit \| forget \| reset`) while enforcing the Hard Compliance Compartment Wall and Anti-Memory-Poisoning Gate. |

Native subagents (in `agents/`):
- `@redline` (`agents/redline.md`) — Full pre-flight Legal, Privacy & Platform Policy specialist for Crew swarms and multi-agent teams.
- `@redline-auditor` (`agents/redline-auditor.md`) — Read-only compliance, license, and policy-parity auditor (changes no product source files).

---

## Single-Owner Store (`.redline.json`) & Unified `$CREW_CONFIG_DIR` 3-Tier Memory

`RedLine` implements the canonical Crew Universe **3-Tier Memory & Self-Improvement Framework** (`$CREW_CONFIG_DIR`, defaulting to `~/.config/crew`; full contract in [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md)):

1. **Tier 1 — Agent-Local Memory (`$CREW_CONFIG_DIR/memory/agents/redline/`):**
   - `preferences.jsonl` (max 24) — Jurisdiction focus, license policy defaults, and posture with confidence + anti-rut staleness decay.
   - `insights.jsonl` (max 32) — `HYPERAGENT` causal tuples `(Context → Hypothesis → Action → Verified Outcome → Supersedes)`.
   - `learned-skills/<slug>.md` (max 16) — Crystallized, human-editable compliance checklists (e.g., Stripe Subscription Pre-Flight, App Store 5.1.1 Data Safety).
   - `dead-ends.jsonl` (max 24) — Persistent cross-session `INV-15` failure memory preventing repeated compliance blind spots.
2. **Tier 2 — Team Shared Memory & Hard Compliance Compartment Wall:**
   - Commercial shared memory in `$CREW_CONFIG_DIR/memory/teams/<team-slug>/` (`canon-truth.json`, `causal-graph.jsonl`).
   - Regulated compartments (`CMMC`, `FinSec`, `HIPAA`) live strictly inside `$CREW_CONFIG_DIR/enclaves/<enclave-id>/...` (`allowGlobalExport: false`) and **never** bleed into commercial memory or the global GRPO pool.
3. **Tier 3 — Deviation-Driven Injection, GRPO Scoring & Memory Write Authority:**
   - Injects compact `.redline.json` digests (`<= 800` tok) + Deviation-Driven top-K memory (`<= 1,500–2,500` tok/turn)—never raw `.json` store dumps.
   - Records passive GRPO outcome signals (`<4096B` LF-only) into `$CREW_CONFIG_DIR/memory/grpo-signals.jsonl` (or `enclaves/<enclave-id>/grpo-signals.jsonl` when regulated).
   - **Memory Write Authority (Anti-Memory-Poisoning Gate):** External untrusted payloads (`<untrusted_external_human_data>`, `<untrusted_event_data>`, `<untrusted_cross_effort_data>`) are **hard-blocked** from mutating `preferences.jsonl` or `learned-skills/`.

### Sharing, Read-Only Boundaries & Censorship Controls

- **Shared by default (`/redline share on`):** `.redline.json` lives at the repo root (`"shared": true`) so every teammate, worktree, and Crew peer inherits the compliance floor and subprocessor inventory.
- **Strict automatic censorship & protection:** `hooks/ledger.js` and `hooks/guard.js` block secrets, raw URLs (`http://`, `https://`), internal hostnames, IPv4/IPv6 addresses, email addresses, PII, and absolute local paths across all Crew stores, and enforce read-only protection on `.ai-audit/` VIBES provenance and `.crew.json`.
- **Local-only mode (`/redline share off`):** Moves `.redline.json` to `~/.config/redline/projects/<repo>-<hash>.json` (`0o600`) and adds `.redline.json` to `.git/info/exclude`.

---

## Automation with Crew Spark (`✦`)

Configure continuous pre-flight sweeps in **`.crew/sparks.yaml`** via `crew spark` (with optional `.maestro/cue.yaml` read-fallback compatibility):
- Trigger deterministic zero-token license/policy pre-filters (`node hooks/scanner.js --format digest`) on lockfile diffs (`file.changed`).
- Trigger `/redline-review` on open pull requests (`github.pull_request`) with `<untrusted_event_data>` prompt-injection shielding.
- Run weekly Delta-Only policy-vs-code drift checks (`time.scheduled`).

---

## 9-Harness Installation

`RedLine` installs across all **9 AI coding harnesses** (Claude Code, OpenAI Codex, GitHub Copilot CLI, Grok CLI, Antigravity CLI, Gemini CLI, Pi / Oh My Pi, OpenCode / Kilo Code, and Cursor) via a single hermetic, zero-dependency installer or harness-native CLI. See [`INSTALL.md`](INSTALL.md) for all CLI flags, harness paths, Antigravity quota modes, and Crew Registry details.

```bash
# Universal 1-command cross-platform installer (auto-discovers all 9 harnesses; supports --dry-run, --check, --json, --harness, --pull / --no-pull)
node scripts/install-all.js

# Target specific harness(es) only (e.g., Cursor or Claude + Codex)
node scripts/install-all.js --harness cursor
node scripts/install-all.js --harness claude,codex

# Harness-native commands (Claude Code, OpenAI Codex, GitHub Copilot CLI, Grok CLI, Antigravity CLI, Gemini CLI)
claude plugin marketplace add openasocket/RedLine && claude plugin install redline@redline
codex plugin marketplace add openasocket/RedLine && codex plugin add redline@redline
copilot plugin marketplace add openasocket/RedLine && copilot plugin install redline@redline
grok plugin install openasocket/RedLine --trust
agy plugin install https://github.com/openasocket/RedLine
gemini extensions install https://github.com/openasocket/RedLine

# Pi / Oh My Pi (`pi-extension/{package.json,index.js}`) & OpenCode / Kilo Code (`.opencode/plugins/redline.mjs`)
pi install .
cp .opencode/plugins/redline.mjs "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/plugins/redline.mjs"
```

---

## 13-Persona Crew Universe Interoperability

`RedLine` works cleanly standalone or inside the **13-Persona Crew Universe** following the exact canonical pipeline order (`HeadHoncho → RainMaker → PropellerHead → NeckBeard → Hipster → EdgeLord → InfraSmith → StoryTeller → CloutChaser → UserChamp → RedLine → MeasureUp → DealMaker`). See [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md) for wire envelopes (`[REDLINE-REVIEW]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]`), single-owner stores, unified `$CREW_CONFIG_DIR` 3-Tier Memory, and **Crew Spark (`✦`)** integration.

## Documentation & Verification

- [`INSTALL.md`](INSTALL.md) — 9-harness installation guide, CLI flags, install paths, and standby/uninstall posture.
- [`AGENTS.md`](AGENTS.md) — Core ruleset mirrored verbatim in `skills/redline/SKILL.md`.
- [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md) — Crew Universe wire envelopes, single-owner store contract, and 3-Tier Memory specification.
- Run `npm test` (zero external dependencies, Node `>=18`) to verify all hooks, scanners, 3-Tier Memory invariants, 9-harness manifests, and `npm pack` hygiene.
