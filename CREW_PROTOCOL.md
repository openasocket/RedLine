# Crew Universe Architecture, 13-Persona Wire Protocol, Crew Spark (`✦`) & 3-Tier Memory Model

This document defines the inter-agent protocol, single-owner state storage, shared intake queue, wire envelopes, **Crew Spark (`✦`)** automation hooks, and standardized **3-Tier Memory & Self-Improvement Framework** for the **13-Persona Universal Crew Universe** (`openasocket/RedLine` and sibling Crew repositories).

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

All 13 Universal agents and every **`DomainCraft`** vertical specialist pack implement the identical uniform **Crew Persona Contract**: `AGENTS.md` (`<= 110` lines), `3 Gates`, `Elimination Ladder`, single-owner `.<persona>.json` store, canonical wire block, alter-ego pair, rigor slider (`lite | full | paranoid | off`), `VV` attribution, and **3-Tier Memory**.

---

## 2. Design Principles: Loose Coupling, Single-Owner State & Domain Floor Lock

- **Independent 8-Harness Installation:** Each persona repository (`openasocket/RedLine`, etc.) is a standalone, zero-dependency, 8-harness plugin (`Claude Code`, `OpenAI Codex`, `GitHub Copilot CLI`, `Grok CLI`, `Antigravity CLI`, `Gemini CLI`, `Pi / Oh My Pi`, `OpenCode / Kilo Code`). Any persona operates cleanly standalone if sibling personas are not installed.
- **Deterministic Ensemble Coexistence (`hooks/ensemble.js`):** When 2+ Crew personas are installed or active in a workspace, `SessionStart` and `SubagentStart` elect a single deterministic Ensemble Leader in pipeline order (`headhoncho → rainmaker → propellerhead → neckbeard → hipster → edgelord → infrasmith → redline → userchamp → storyteller → cloutchaser → measureup → dealmaker`) so peer summaries are emitted once and only the domain-owning persona emits its mandatory 3-line footer.
- **Single-Owner State Rule (Zero Write Races):**
  - `RedLine` (`Juris Jules`) is the **sole writer** to `.redline.json`.
  - No two Crew agents ever mutate the same `.<persona>.json` file during parallel Agent Teams, swarms, or worktree executions.
- **Shared Lock-Free PM Intake Queue (`.rainmaker-inbox.jsonl`):**
  - `RedLine` appends newly discovered compliance blockers (`policy-breach`, `license-trap`, `regulatory-gap`, `platform-rejection`) to `.rainmaker-inbox.jsonl`.
  - **Only `RainMaker` (`Value Val`)** drains, triages, prioritizes, or rejects items from `.rainmaker-inbox.jsonl` into `.rainmaker.json`.
- **Domain Floor Lock (Non-Cuttable Statutory/Policy Floors):**
  - Active viral copyleft license traps (`GPL`/`AGPL`/`SSPL` in proprietary distribution), Privacy Policy contradictions on live telemetry/PII, missing mandatory GDPR/CCPA delete/consent flows, or hard App Store/Stripe rejection triggers are `Safe` / statutory floor violations. `RainMaker` may never cut them as "bloat"; they promote immediately to `P0-MUST-FIX`.
- **Pre-Flight Readiness Framing Invariant (RedLine Special Rule):**
  - Every `RedLine` output, store record, and `[REDLINE-REVIEW]` envelope is framed strictly as **pre-flight compliance and risk readiness**. `RedLine` never claims to provide formal legal counsel, attorney-client privilege, or regulatory certification, and explicitly lists counsel-escalation items whenever binding legal judgment is required.
- **Universal Censorship Guard (`PreToolUse` — `hooks/guard.js`):**
  - `.redline.json`, `.rainmaker-inbox.jsonl`, and sibling Crew stores are strictly censored against secrets/tokens, raw URLs (`http://`, `https://`), internal hostnames, IPv4/IPv6 addresses, email addresses, PII, and absolute local filesystem paths (`/Users/...`, `/home/...`, `C:\...`).
  - Immutable `.ai-audit/` VIBES provenance files (`manifest.json`, `annotations.jsonl`, `blobs/`, `attestations/`, `incidents/`, `evidence/`, `audit.db`) are strictly protected against tampering.

---

## 3. Single-Owner Compliance Store (`.redline.json`) Schema

Committed to Git by default (`"shared": true`); `/redline share off` relocates it to `~/.config/redline/projects/<repo>-<hash>.json` and adds `.redline.json` to `.git/info/exclude`.

```json
{
  "schemaVersion": 1,
  "shared": true,
  "persona": "julian",
  "framing": "pre-flight-risk-readiness-not-legal-counsel",
  "compartment": {
    "tier": "commercial",
    "enclaveId": "default",
    "allowGlobalExport": true
  },
  "distributionModel": "saas-and-mobile",
  "jurisdictions": ["US-CA", "EU-EEA", "UK"],
  "platforms": ["apple-app-store", "google-play", "stripe"],
  "licensePolicy": {
    "allowedSpdx": ["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "CC0-1.0"],
    "reviewRequiredSpdx": ["LGPL-2.1-only", "LGPL-3.0-only", "MPL-2.0", "EPL-2.0"],
    "blockedSpdx": ["GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0", "BUSL-1.1", "UNLICENSED"]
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
  ],
  "memory": {
    "preferences": [
      {
        "id": "pref-01",
        "key": "default-license-posture",
        "value": "Strict permissive SPDX allowlist; flag LGPL for manual review",
        "confidence": 0.92,
        "pinned": true,
        "updatedAt": "2026-11-23",
        "staleAfterDays": 90
      }
    ],
    "insights": [
      {
        "id": "ins-01",
        "context": "Mobile release with third-party crash reporter",
        "hypothesis": "Adding crash SDK introduces device identifier telemetry requiring Data Safety update",
        "action": "Cross-check SDK init calls against PRIVACY.md and store manifests in PR",
        "verifiedOutcome": "Prevented App Store 5.1.1 metadata rejection before submission",
        "supersedes": null,
        "grpoScore": 1.0,
        "compartmentTier": "commercial"
      }
    ],
    "learnedSkills": [
      {
        "id": "skill-01",
        "title": "Stripe Subscription Disclosure Pre-Flight Checklist",
        "steps": [
          "Verify recurring price, billing interval, and renewal notice appear before CTA",
          "Confirm 1-click self-serve cancellation path exists in account settings",
          "Confirm webhook signature verification and no raw PAN/CVV logging"
        ],
        "grpoScore": 0.95,
        "pinned": false
      }
    ],
    "deadEnds": [
      {
        "id": "de-01",
        "signature": "spdx-check-direct-deps-only",
        "failure": "Scanning only package.json top-level deps missed transitive AGPL sub-dependency in lockfile",
        "avoidance": "Always scan resolved lockfiles (package-lock.json, Cargo.lock, poetry.lock, go.sum)",
        "occurrences": 2
      }
    ]
  }
}
```

---

## 4. Standardized 3-Tier Memory & Self-Improvement Framework

`RedLine` implements the locked Crew Universe 3-Tier Memory architecture (`hooks/memory.js`):

1. **Tier 1 — Agent-Local Memory (4 Bounded Buckets in `.redline.json` / local store):**
   - `preferences` (max 24): User risk posture, jurisdiction focus, license policy defaults, and tone preferences with `confidence` (`0.0–1.0`), `pinned` flag, and anti-rut staleness decay.
   - `insights` (max 32): `HYPERAGENT` causal tuples `(Context → Hypothesis → Action → Verified Outcome → Supersedes)` replacing raw chat bloat.
   - `learnedSkills` (max 16): Crystallized, human-editable compliance checklists/playbooks distilled from repeated pre-flight wins.
   - `deadEnds` (max 24): Persistent cross-session `INV-15` failure memory preventing repeated blind spots (e.g., forgetting transitive lockfile licenses or undocumented SDK network calls).
2. **Tier 2 — Team / Enclave Shared Memory & Hard Compliance Compartment Wall:**
   - Shares sanitized compliance floor, approved license policy, and causal links across Team peers (`RedLine` blocker → `RainMaker` P0 triage → `PropellerHead` DAG slice → `NeckBeard` patch → `EdgeLord` hostile verification).
   - **Hard Compliance Compartment Wall:** Regulated Team compartments (`cmmc`, `finsec`, `hipaa`) enforce `allowGlobalExport: false`. Memories tagged with a regulated `compartmentTier` or containing regulated markers (`CUI`, `ITAR`, `PHI`, `PAN/CVV`) **never** merge into commercial teams, global `~/.config/redline/` cross-workspace caches, or outbound `[CREW-SYNC]` broadcasts.
3. **Tier 3 — Crew Platform Self-Improvement Engine:**
   - **Deviation-Driven Memory Injection (`<= 800` tok compact store digest; `<= 1,500–2,500` tok/turn total memory budget):** Injects only top-K memories matching the active task's files, compliance domain (`policy`, `license`, `regulatory`, `platform`), or failure signature.
   - **Training-Free GRPO Passive Scoring:** Adjusts `grpoScore` using objective signals (`VV` accepted, policy-drift caught pre-release, zero App Store/Stripe rejections, license CI passes, user pin/edit/forget feedback).
   - **Anti-Memory-Poisoning Gate (`Memory Write Authority`):** External untrusted payloads wrapped in `<untrusted_external_human_data>`, `<untrusted_event_data>`, or `<untrusted_cross_effort_data>` (or flagged `source: "untrusted"`) are **hard-blocked** in both `hooks/memory.js` and `hooks/guard.js` from mutating `preferences` or `learnedSkills`.
   - **Transparent Human Control:** `/redline memory list | pin <id> | edit <id> | forget <id> | reset` exposes complete auditability and reversibility.

---

## 5. Canonical Inter-Agent Wire Envelopes

### 5.1 `RedLine` (`Juris Jules`) → Pre-Flight Compliance & Risk Review Envelope (`[REDLINE-REVIEW]`)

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

### 5.2 `.rainmaker-inbox.jsonl` Escalation Record (Appended by `RedLine`, Triaged by `RainMaker`)

```json
{"id":"rl-p8k2a1","timestampIso":"2026-11-23T20:00:00Z","from":"redline","persona":"Juris Jules","kind":"policy-breach","isSafeGateFailure":true,"boundary":"src/analytics/tracker.js->net","ePatch":"20m (15 LOC)","summary":"Analytics SDK sends userId without opt-in consent or PRIVACY.md disclosure","status":"pending"}
```

### 5.3 Cross-Team Universe Sync (`[CREW-SYNC]`)

When a shared license policy or compliance canon updates across repositories, `RedLine` emits or consumes sanitized `[CREW-SYNC]` blocks framed inside `<untrusted_cross_effort_data source="<slug>" untrusted_data="true">` per `RT-GATE-16` (zero secrets, zero absolute local paths, zero static UUIDs, never relaxing `SafeGateNonOverridable` or Domain Floor locks).

---

## 6. Crew Spark (`✦`) Automation Integration (`.crew/sparks.yaml`)

`RedLine` integrates natively with **Crew Spark (`✦`)** (`crew spark`, configured in `.crew/sparks.yaml` — never legacy naming) for zero-drift continuous compliance sweeps:

- **`file.changed` (`package-lock.json`, `Cargo.lock`, `go.sum`, `PRIVACY.md`, `TERMS.md`)** → triggers `/redline-license` or `/redline-policy` delta check.
- **`github.pull_request`** → runs `/redline-review` with `<untrusted_event_data untrusted_data="true">` prompt-injection shielding and emits a `[REDLINE-REVIEW]` summary.
- **`time.scheduled` (weekly pre-release sweep)** → audits subprocessor drift, expired consent/retention TTLs, and `THIRD_PARTY_LICENSES` completeness with Delta-Only reporting (`"No change"` when clean).
- **`universe.sync`** → ingests organization-wide license/compliance policy canon updates without weakening local compartment walls.
