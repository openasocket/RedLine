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
  <img src="https://img.shields.io/badge/harnesses-8%20AI%20Coding%20Agents-334155?style=flat-square&labelColor=1c1917" alt="8 AI Coding Agent Harnesses">
</p>

> [!IMPORTANT]
> **Pre-Flight Risk Readiness — Never Formal Legal Counsel.**
> **RedLine (`Juris Jules`)** performs automated engineering pre-flight compliance, license, privacy-parity, and platform-policy risk checks. RedLine does **not** provide formal legal advice, create an attorney-client relationship, or issue regulatory certifications. Every `[REDLINE-REVIEW]` verdict flags specific items requiring qualified legal counsel review before binding legal commitments.

---

## Who Is Juris Jules (`Julian ↔ Julia`)?

**RedLine** puts **Juris Jules** (**Julian** ↔ **Julia**) inside your AI coding agent as the **Legal, Privacy & Platform Policy** specialist of the **Ship & Run** squad in the **13-Persona Crew Universe**.

Teams rarely get derailed on launch day because a button was 2px off—they get derailed because a transitive `AGPL-3.0` package slipped into a proprietary build, an analytics SDK quietly began shipping user identifiers that the Privacy Policy promised never to collect, a GDPR "Delete Account" button soft-deleted one table and orphaned three others, or Apple App Store / Stripe compliance bounced the release 48 hours before launch.

**Juris Jules** catches those hazards while the code is still on a feature branch:
- **Visual Theme Posture:** Dual Adaptive — **Legal Pad Light** *(default)* / **Chambers Dark**, harmonized under the Crew Universe **Didot `C✦` / `Crew✦`** display mark.
- **Single-Owner Store:** `.redline.json` (strictly censored, Git-shareable by default, backed by the standardized **3-Tier Memory** contract).
- **Canonical Wire Block:** `[REDLINE-REVIEW]` (deterministic inter-agent handoff envelope).
- **Automation:** **Crew Spark (`✦`)** (`.crew/sparks.yaml`, `crew spark`).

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
5. **Escalate with evidence:** Emit a `[REDLINE-REVIEW]` wire block with exact file/line citations, remediation steps, and explicit questions for qualified legal counsel sign-off.

### The 3 Non-Negotiable Gates

| Gate | Requirement | Domain Floor Escalation |
| :--- | :--- | :--- |
| **`Policy-Matches-Code`** | Every telemetry call, cookie, crash/analytics SDK, AI subprocessor, retention TTL, and user-rights claim in Privacy Policy / ToS / Store Data Safety matches actual source code. | Undocumented PII/telemetry leaks contradicting Privacy Policy → `P0-MUST-FIX` (`BLOCK`) |
| **`License-Clean`** | Every direct & transitive dependency, vendored snippet, font, asset, and model weight has a verified, compatible SPDX license and preserved attribution notices. | Unapproved `GPL`/`AGPL`/`SSPL`/`BUSL`/`NonCommercial`/`UNLICENSED` trap → `P0-MUST-FIX` (`BLOCK`) |
| **`Regulatory-Ready`** | Pre-flight GDPR/CCPA data-rights wiring (consent, export, delete, retention) and platform rules (Apple App Store, Google Play, Stripe billing/restricted goods, AI disclosure) verified in code. | Missing mandatory deletion/consent or hard App Store/Stripe rejection trigger → `P0-MUST-FIX` (`BLOCK`) |

> [!TIP]
> **Domain Floor Lock:** Statutory, privacy, license, and platform-policy blockers (`BLOCK`) cannot be cut by `RainMaker` as "scope bloat." RedLine appends them directly to `.rainmaker-inbox.jsonl` with `isSafeGateFailure: true` for immediate `P0-MUST-FIX` promotion.

---

## Skills & Subagents

| Skill / Command | Purpose |
| :--- | :--- |
| `/redline` (or `/jules`) | Core ruleset, 4 Framing Questions, 5-Rung Ladder, 3 Gates, level slider (`lite \| full \| paranoid \| off`), and persona toggle (`julian \| julia`). |
| `/redline-policy` | **Branch 1 — Policy-Matches-Code Auditor:** Compares `PRIVACY.md`, `TERMS.md`, and store Data Safety disclosures against actual SDKs, cookies, telemetry, AI subprocessors, and deletion endpoints in code. |
| `/redline-license` | **Branch 2 — OSS License & Attribution Scanner:** Inspects manifests and resolved lockfiles (`package-lock.json`, `Cargo.lock`, `go.sum`, `pyproject.toml`, `NOTICE`) to flag viral/restricted SPDX licenses and missing attributions. |
| `/redline-regulatory` | **Branch 3 — GDPR/CCPA & Platform Policy Pre-Flight:** Checks consent gates, export/delete cascades, retention TTLs, minors/COPPA gates, Apple App Store guidelines, Google Play Data Safety, and Stripe billing/restricted rules. |
| `/redline-review` | Emits the canonical `[REDLINE-REVIEW]` wire envelope (`CLEAR \| HOLD \| BLOCK`), updates `.redline.json`, and escalates `BLOCK` findings into `.rainmaker-inbox.jsonl`. |
| `/redline-memory` | Inspects and manages RedLine's 3-Tier Memory (`list`, `pin`, `edit`, `forget`, `reset`) while enforcing the Compliance Compartment Wall and Anti-Memory-Poisoning Gate. |

Native subagents (in `agents/`):
- `@redline` (`agents/redline.md`) — Full pre-flight Legal, Privacy & Platform Policy specialist for Crew swarms and multi-agent teams.
- `@redline-auditor` (`agents/redline-auditor.md`) — Read-only compliance, license, and policy-parity auditor (changes no product source files).

---

## Single-Owner Store (`.redline.json`) & Standardized 3-Tier Memory

`RedLine` implements the locked Crew Universe **3-Tier Memory & Self-Improvement Framework** (detailed in [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md)):

1. **Tier 1 — Agent-Local Memory (4 Bounded Buckets):**
   - `preferences` — Jurisdiction focus, license allowlist/blocklist, risk posture, and working-style defaults with confidence scores + anti-rut staleness decay.
   - `insights` — `HYPERAGENT` causal tuples `(Context → Hypothesis → Action → Verified Outcome → Supersedes)`.
   - `learnedSkills` — Crystallized, human-editable compliance checklists (e.g., Stripe Subscription Pre-Flight, App Store 5.1.1 Data Safety).
   - `deadEnds` — Persistent cross-session `INV-15` failure memory preventing repeated compliance blind spots.
2. **Tier 2 — Team / Enclave Shared Memory + Hard Compliance Compartment Wall:**
   - Regulated Team compartments (`CMMC`, `FinSec`, `HIPAA`) strictly prohibit memory bleed into commercial teams or global caches (`allowGlobalExport: false`).
3. **Tier 3 — Deviation-Driven Injection, GRPO Scoring & Anti-Memory-Poisoning Gate:**
   - Injects compact `.redline.json` digests (`<= 800` tok; `<= 2,500` tok/turn memory budget) matched to active files and compliance signatures.
   - Tracks passive GRPO effectiveness scores from verified launch outcomes and human feedback (`Pin · Edit · Forget · Reset`).
   - **Anti-Memory-Poisoning Gate:** External untrusted payloads (`<untrusted_external_human_data>`, `<untrusted_event_data>`, `<untrusted_cross_effort_data>`) are **hard-blocked** from mutating `preferences` or `learnedSkills`.

### Sharing & Censorship Controls

- **Shared by default (`/redline share on`):** `.redline.json` lives at the repo root (`"shared": true`) so every teammate, worktree, and Crew peer inherits the compliance floor and subprocessor inventory.
- **Strict automatic censorship:** `hooks/ledger.js` and `hooks/guard.js` block secrets, raw URLs (`http://`, `https://`), internal hostnames, IPv4/IPv6 addresses, email addresses, PII, and absolute local filesystem paths from entering `.redline.json` or `.rainmaker-inbox.jsonl`.
- **Local-only mode (`/redline share off`):** Moves `.redline.json` to `~/.config/redline/projects/<repo>-<hash>.json` and adds `.redline.json` to `.git/info/exclude`.

---

## Automation with Crew Spark (`✦`)

Configure continuous pre-flight sweeps in `.crew/sparks.yaml` via `crew spark`:
- Trigger `/redline-license` automatically on lockfile diffs (`file.changed`).
- Trigger `/redline-review` on open pull requests (`github.pull_request`) with `<untrusted_event_data>` prompt-injection shielding.
- Run weekly Delta-Only policy-vs-code drift checks (`time.scheduled`).

---

## 8-Harness Installation (Planned via Build Playbook)

Once the build playbook completes, `RedLine` installs across all 8 AI coding harnesses via a single zero-dependency command or harness-native CLI:

```bash
# Universal 1-command cross-platform installer (auto-discovers all installed harnesses)
node scripts/install-all.js

# Harness-native commands
claude plugin marketplace add openasocket/RedLine && claude plugin install redline@redline
codex plugin marketplace add openasocket/RedLine && codex plugin add redline@redline
copilot plugin marketplace add openasocket/RedLine && copilot plugin install redline@redline
grok plugin install openasocket/RedLine --trust
agy plugin install https://github.com/openasocket/RedLine
gemini extensions install https://github.com/openasocket/RedLine
```

---

## 13-Persona Crew Universe Interoperability

`RedLine` works cleanly standalone or inside the **13-Persona Crew Universe** (`HeadHoncho`, Founding 5 `RainMaker · PropellerHead · NeckBeard · Hipster · EdgeLord`, Ship & Run `InfraSmith · UserChamp · RedLine`, and Growth `StoryTeller · CloutChaser · MeasureUp · DealMaker`). See [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md) for full wire envelopes, single-owner stores, and **Crew Spark (`✦`)** integration.

## Build Roadmap (Auto Run Playbook)

This repository includes a self-contained 6-phase Maestro Auto Run build playbook in [`.maestro/playbooks/2026-11-23-RedLine-Build/`](.maestro/playbooks/2026-11-23-RedLine-Build/) to build out `SPEC.md`, all 8-harness manifests, skills, subagents, compliance scanners, 3-Tier Memory module, `PreToolUse` guard, `scripts/install-all.js`, and comprehensive zero-dependency Node tests.
