<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo.png">
    <img src="assets/logo.png" alt="RedLine — Juris Jules (Julian ↔ Julia)" width="220">
  </picture>
</p>

<h1 align="center">RedLine — Juris Jules (Julian ↔ Julia)</h1>

<p align="center">
  <em>Engineering pre-flight legal, privacy, OSS license, and platform-policy risk readiness — never formal legal counsel.</em>
</p>

<p align="center">
  <a href="https://github.com/openasocket/RedLine">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/badge-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="assets/badge.png">
      <img src="assets/badge.png" alt="RedLine Pre-Flight Verified: Policy-Parity · License-Clean · Regulatory-Ready" width="456" height="28">
    </picture>
  </a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-v0.2.1-b91c1c?style=flat-square&labelColor=1c1917" alt="Version v0.2.1">
  <img src="https://img.shields.io/badge/license-AGPL--3.0-d97706?style=flat-square&labelColor=1c1917" alt="AGPL-3.0-only">
  <img src="https://img.shields.io/badge/harnesses-9%20Harnesses-334155?style=flat-square&labelColor=1c1917" alt="9 Harnesses">
  <img src="https://img.shields.io/badge/deps-Zero%20Runtime%20Deps-0f766e?style=flat-square&labelColor=1c1917" alt="Zero Runtime Deps">
  <img src="https://img.shields.io/badge/tests-170%20Tests%20Passing-15803d?style=flat-square&labelColor=1c1917" alt="170 Tests Passing">
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dual-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-dual.png">
    <img src="assets/hero-dual.png" width="880" alt="RedLine Dual-Persona Hero Portraits: Juris Jules — Julian and Julia">
  </picture>
</p>

<p align="center">
  Pre-flight legal, privacy, OSS license, and platform-policy risk readiness that keeps Policies matched to Code, dependencies License-Clean, and launches Regulatory-Ready without ever masquerading as formal legal counsel.<br>
  <strong>Standby by default</strong> (0-byte overhead until invoked) across 9 AI coding harnesses, backed by deterministic scanners, fail-closed PreToolUse guards, and a single-owner <code>.redline.json</code> compliance ledger.
</p>

| Default Persona: **Juris Julian** (`/redline persona julian`) | Companion Persona: **Juris Julia** (`/redline persona julia`) |
| :---: | :---: |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/julian-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/julian.png"><img src="assets/julian.png" width="180" alt="Juris Jules — Julian"></picture><br><br><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/badge.png"><img src="assets/badge.png" width="380" alt="Juris Julian Pre-Flight Badge"></picture><br><br><picture><source media="(prefers-color-scheme: dark)" srcset="assets/seal-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/seal-light.png"><img src="assets/seal.png" width="220" height="220" alt="Juris Julian Pre-Flight Verification Seal"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/julia-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/julia.png"><img src="assets/julia.png" width="180" alt="Juris Jules — Julia"></picture><br><br><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-julia-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/badge-julia.png"><img src="assets/badge-julia.png" width="380" alt="Juris Julia Pre-Flight Badge"></picture><br><br><picture><source media="(prefers-color-scheme: dark)" srcset="assets/seal-julia-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/seal-julia-light.png"><img src="assets/seal-julia.png" width="220" height="220" alt="Juris Julia Pre-Flight Verification Seal"></picture> |

> [!IMPORTANT]
> **Pre-Flight Risk Readiness — Never Formal Legal Counsel.**
> **RedLine (`Juris Jules`)** performs automated engineering pre-flight compliance, license, privacy-parity, and platform-policy risk checks. RedLine does **not** provide formal legal advice, create an attorney-client relationship, or issue regulatory certifications. Every `[REDLINE-REVIEW]` verdict flags specific items requiring qualified legal counsel sign-off before binding legal commitments.

---

## How It Works: Core Workflow, Gates & Standby Activation

**RedLine** puts **Juris Jules** (**Julian** ↔ **Julia**) inside your AI coding agent as the **Legal, Privacy & Platform Policy** lead of the **Ship & Run** (`ops`) squad in the **Crew Universe**.

### Standby-by-Default Activation (`hooks/activation.js`)

RedLine ships dormant in standalone mode so it never taxes unrelated sessions:
- **0 bytes on `SessionStart`**, **0 bytes on ordinary prompts**, and **0 guard interference** until explicitly activated.
- **One-shot activation:** `/redline <prompt>` (or `/redline <level> <prompt>`) activates RedLine + its guard for **that turn only**; the next ordinary prompt returns cleanly to standby.
- **Session-scoped enable:** `/redline on` (or `/redline lite|full|paranoid`) enables RedLine for the current session; `/redline off` returns to standby.
- **Whole-Crew lazy mode:** `/crew on` enables relevance-gated hydration across installed Crew personas (each persona hydrates once only when a prompt matches its domain).
- **Explicit env opt-in:** `CREW_ACTIVE_PERSONA=redline`, `CREW_SOLO_PERSONA=redline`, `CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, `REDLINE_LEVEL=lite|full|paranoid`, or `REDLINE_AUTO_ACTIVATE=1`.

### 4 Pre-Flight Framing Questions

Before a feature, dependency change, SDK integration, or release ships, **Juris Jules** reads the diff, `.redline.json`, `.rainmaker.json`, `.neckbeard.json`, dependency lockfiles, and policy docs, then asks:

1. **Policy-to-Code Parity:** What personal data, telemetry, cookies, AI prompts, or third-party subprocessors does this code collect, store, or transmit—and does our Privacy Policy / Terms / Data Safety sheet disclose every single one?
2. **OSS License & Attribution Hygiene:** What SPDX licenses enter the dependency graph, vendored snippets, fonts, or model weights (`GPL`, `AGPL`, `SSPL`, `BUSL`, `NonCommercial`, `UNLICENSED`)—and are `LICENSE` / `NOTICE` / attribution files preserved?
3. **Regulatory & Data-Rights Readiness:** Does this touch GDPR/CCPA lawful basis, opt-in consent gates, data-subject export/deletion, retention TTLs, minors/COPPA gates, or cross-border transfers—and are those rights enforced in code?
4. **Platform Policy & Payment Rules:** Could this flow trigger an Apple App Store Review, Google Play Data Safety, Stripe Restricted Business / Billing disclosure, or AI-transparency rejection?

### 5-Rung Compliance Risk Elimination Ladder

Take the first rung that eliminates the hazard:

1. **Don't collect it:** Skip collecting, logging, or transmitting the sensitive data altogether—zero collection eliminates consent, retention, and breach liability.
2. **Swap the license:** Replace a copyleft or restricted dependency (`GPL`/`AGPL`/`SSPL`/`BUSL`/`NonCommercial`/`UNLICENSED`) with a permissive SPDX alternative (`MIT`/`Apache-2.0`/`BSD-3-Clause`/`ISC`).
3. **Enforce in code, not fine print:** Wire cascading deletion, opt-in telemetry defaults, age gates, and transparent renewal disclosures directly into code instead of hiding disclaimers in Terms.
4. **Ship policy & code in one PR:** Update `PRIVACY.md`, `TERMS.md`, Data Safety forms, subprocessor inventories, and `THIRD_PARTY_LICENSES` alongside the code change so policy and implementation never drift.
5. **Escalate with evidence:** Emit a `[REDLINE-REVIEW]` wire block (and `[CREW-PUSHBACK]` when challenging a hazardous ask) with exact `file:line` citations, concrete fixes, and explicit questions for qualified legal counsel.

### 3 Non-Negotiable Gates & Domain Floor Lock

| Gate | Requirement | Domain Floor Escalation |
| :--- | :--- | :--- |
| **`Policy-Matches-Code`** | Telemetry calls, cookies, crash/analytics SDKs, AI subprocessors, retention TTLs, and user-rights claims in Privacy Policy / ToS / Store Data Safety match actual source code. | Undocumented PII/telemetry contradicting Privacy Policy → `P0-MUST-FIX` (`BLOCK`) + `[CREW-PUSHBACK id=<id> from=redline severity=hard-block]` |
| **`License-Clean`** | Direct & transitive dependencies, vendored snippets, fonts, assets, and model weights have verified, compatible SPDX licenses and preserved attribution notices. | Unapproved `GPL`/`AGPL`/`SSPL`/`BUSL`/`NonCommercial`/`UNLICENSED` trap → `P0-MUST-FIX` (`BLOCK`) + `[CREW-PUSHBACK id=<id> from=redline severity=hard-block]` |
| **`Regulatory-Ready`** | Pre-flight GDPR/CCPA data-rights wiring (consent, export, delete, retention) and platform rules (Apple App Store, Google Play, Stripe billing/restricted goods, AI disclosure) verified in code. | Missing mandatory deletion/consent or hard App Store/Stripe rejection trigger → `P0-MUST-FIX` (`BLOCK`) + `[CREW-PUSHBACK id=<id> from=redline severity=hard-block]` |

- **Domain Floor Lock:** Viral licenses, hidden PII/telemetry, missing deletion/consent, or hard App Store/Stripe blocks bypass ROI triage—RedLine appends sanitized `<4096B` LF-only records (`isSafeGateFailure: true`) to `.rainmaker-inbox.jsonl` for `P0-MUST-FIX` promotion and emits `[CREW-PUSHBACK id=<id> from=redline severity=hard-block]`.
- **Grounded Candor (Anti-Sycophancy):** No filler openers; praise only verified results; enforce the 3 Gates and hold valid objections absent new facts or a logged override (Domain Floor locked).

---

## Included Skills, Subagents, Commands & Modes

The core ruleset in [`AGENTS.md`](AGENTS.md) (`<= 110` lines) is mirrored verbatim in [`skills/redline/SKILL.md`](skills/redline/SKILL.md).

### Skills, Subagents & Harness Rules

| Component | Source | Mode | Purpose |
| :--- | :--- | :--- | :--- |
| `/redline` (root) | [`skills/redline/SKILL.md`](skills/redline/SKILL.md) | Writer (`.redline.json`) | Core ruleset, 4 Framing Questions, 5-Rung Ladder, 3 Gates, level slider (`lite \| full \| paranoid \| off`), and persona switch (`julian \| julia`). |
| `/redline-policy` | [`skills/redline-policy/SKILL.md`](skills/redline-policy/SKILL.md) | Audit / PR-sync | **Branch 1 — Policy-Matches-Code:** Compares `PRIVACY.md`, `TERMS.md`, iOS `PrivacyInfo.xcprivacy`, and Data Safety sheets against actual SDKs, cookies, telemetry, AI subprocessors, and deletion endpoints. |
| `/redline-license` | [`skills/redline-license/SKILL.md`](skills/redline-license/SKILL.md) | Audit / PR-sync | **Branch 2 — OSS License & Attribution:** Inspects manifests, lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `poetry.lock`, `go.sum`), compound SPDX `AND`/`OR` expressions, vendored headers, fonts, and model weights; checks `LICENSE`/`NOTICE`/`THIRD_PARTY_LICENSES`. |
| `/redline-regulatory` | [`skills/redline-regulatory/SKILL.md`](skills/redline-regulatory/SKILL.md) | Audit / PR-sync | **Branch 3 — Regulatory & Platform Pre-Flight:** Verifies consent gates, export/cascading-delete paths, retention TTLs, COPPA/age gates, Apple App Store (3.1.1, 5.1.1(v)), Google Play Data Safety, and Stripe billing/restricted/webhook rules. |
| `/redline-review` | [`skills/redline-review/SKILL.md`](skills/redline-review/SKILL.md) | Writer (`.redline.json` + inbox) | Emits canonical `[REDLINE-REVIEW]` (`CLEAR \| HOLD \| BLOCK`) and `[CREW-PUSHBACK]` envelopes, updates `.redline.json`, and appends `BLOCK` findings (`<4096B` LF-only) to `.rainmaker-inbox.jsonl`. |
| `/redline-memory` | [`skills/redline-memory/SKILL.md`](skills/redline-memory/SKILL.md) | Memory Inspector | Inspects, pins, edits, forgets, or resets `$CREW_CONFIG_DIR` 3-Tier Memory while enforcing the Hard Compliance Compartment Wall and Anti-Memory-Poisoning Gate. |
| `/redline-web` | [`skills/redline-web/SKILL.md`](skills/redline-web/SKILL.md) | On-demand Web / Laws | Guides authorization-gated 3-pass web privacy scans (`engine/web-scanner.js`), exportable rules blobs (`engine/web-rules-blob.js`), and offline official privacy-law lookups (`engine/laws-sync.js`). |
| `@redline` | [`agents/redline.md`](agents/redline.md) | Writer specialist | Full pre-flight Legal, Privacy & Platform Policy subagent for multi-agent swarms and compliance fixes. |
| `@redline-auditor` | [`agents/redline-auditor.md`](agents/redline-auditor.md) | **Read-only** auditor | Strictly read-only compliance, license, and policy-parity subagent (modifies no product source files). |
| Cursor rule | [`rules/redline.mdc`](rules/redline.mdc) | Harness rule | Compact Cursor IDE/CLI ruleset synced to `~/.cursor/rules/redline.mdc`. |

### Slash Triggers, Subcommands & Store Sharing

- **Triggers & aliases:** `/redline`, `/jules`, `/julian`, `/julia`, `/juris`, `@redline`, `$redline`, `/redline-memory`, `/redline-web`, plus whole-Crew `/crew on|off|status`.
- **Subcommands:**
  - `on|enable`, `off|disable`, `lite|full|paranoid|ultra` (`ultra` normalizes to `paranoid`)
  - `<prompt>` or `<level> <prompt>` — turn-scoped one-shot invocation
  - `status`, `help`, `crew`
  - `persona julian|julia` (or bare `/julian`, `/julia`)
  - `policy`, `license`, `regulatory`, `review` — run live Zero-Noise deterministic scans
  - `web [<url>]` (or `/redline-web [<url>]`) — emit compact on-demand 3-pass web privacy scanner & SARIF commands (zero hook network I/O)
  - `laws [status|query <term>|sync|diff]` — inspect or query local SHA-256-verified privacy-law bundles offline (`< 50ms`, zero hook network I/O)
  - `memory [inspect|list|pin <id>|unpin <id>|edit <id> <text>|forget <id>|reset [--all]]`
  - `share on|off` — toggle repo-shared `.redline.json` (default) vs local-only mode:
    - **`/redline share off`** moves the store to `${XDG_CONFIG_HOME:-~/.config}/redline/projects/<repo>-<hash>.json` (`0o600`), runs `git rm --cached -f .redline.json`, and adds `.redline.json` to `.git/info/exclude`.

### Runtime Environment Variables

| Variable | Effect |
| :--- | :--- |
| `REDLINE_LEVEL` | Session default rigor (`lite \| full \| paranoid \| ultra \| off`); setting a non-`off` level also activates RedLine without a slash command. |
| `REDLINE_PERSONA` | Default alter-ego (`julian` or `julia`; overrides `${XDG_CONFIG_HOME:-~/.config}/redline/config.json`). |
| `REDLINE_GUARD=0` | Disables the `PreToolUse` guard (`hooks/guard.js`). |
| `REDLINE_SUBAGENTS=0` | Disables `SubagentStart` compliance floor injection (`hooks/subagent-start.js`). |
| `REDLINE_STRICT_LICENSES=1` | Enforces viral copyleft (`AGPL`/`GPL`/`SSPL`/`BUSL`) blocking in `hooks/guard.js` even outside `paranoid` mode. |
| `CREW_ACTIVE_PERSONA` | Activates only the targeted persona ID (`hooks/activation.js`); in `hooks/guard.js`, non-`redline` values (or `REDLINE_ROLE=worker`) enforce single-owner write protection on `.redline.json`. |
| `CREW_SOLO_PERSONA` | Activates only the targeted persona ID (`hooks/activation.js`) and, when set to `redline`, forces solo mode (`isEnsemble: false`) in `hooks/ensemble.js`. |
| `CREW_ENABLED=1` | Activates whole-Crew relevance-gated mode immediately. |
| `CREW_EAGER_LOAD=1` | Legacy upfront session loading (bypasses standby). |
| `REDLINE_AUTO_ACTIVATE=1` | Auto-activates RedLine at its default level without a slash command. |

---

## Quick Install & 9-Harness Setup

Zero runtime npm dependencies (Node.js `>=18` built-ins only). See [`INSTALL.md`](INSTALL.md) for all 9 harness paths, environment overrides, Antigravity quota modes, and Crew Registry details.

```bash
# Auto-discover and sync all detected harnesses (9 harnesses + Crew Registry)
npm run sync
# Equivalents:
npm run install:all
node scripts/install-all.js
redline-sync # when bin is linked on PATH

# Read-only preview / machine-readable audit (writes nothing)
node scripts/install-all.js --dry-run
node scripts/install-all.js --check --json

# Target specific harness(es) only (repeatable or comma-separated; alias: --harnesses)
node scripts/install-all.js --harness cursor
node scripts/install-all.js --harnesses claude,codex

# Optional guarded fast-forward git pull (OFF by default; --no-pull is the default)
node scripts/install-all.js --pull

# Antigravity CLI billing mode (defaults to 1x `skills` mode; avoids 4x custom-agent quota tax)
node scripts/install-all.js --harness antigravity --antigravity-mode=skills   # alias: --antigravity-skills
node scripts/install-all.js --harness antigravity --antigravity-mode=agents   # alias: --antigravity-agents

# Optional SlopTimize (`st`) and CrewGraph (`crew-graph`) graph-navigation policy (persisted to ${XDG_CONFIG_HOME:-~/.config}/redline/config.json)
node scripts/install-all.js --sloptimize=auto --graph-nav=auto
node scripts/install-all.js --no-sloptimize --no-graph-nav
```

### Harness-Native & Targeted Commands

```bash
# Claude Code, OpenAI Codex, GitHub Copilot CLI, Grok CLI, Gemini CLI
claude plugin marketplace add openasocket/RedLine && claude plugin install redline@redline
codex plugin marketplace add openasocket/RedLine && codex plugin add redline@redline
copilot plugin marketplace add openasocket/RedLine && copilot plugin install redline@redline
grok plugin install openasocket/RedLine --trust
gemini extensions install https://github.com/openasocket/RedLine

# Antigravity CLI (after native install, run the installer to apply 1x `skills` mode on Antigravity >= 1.5.17)
agy plugin install https://github.com/openasocket/RedLine
node scripts/install-all.js --harness antigravity

# Pi / Oh My Pi
pi install .

# OpenCode / Kilo Code (copies filtered bundle to ${XDG_CONFIG_HOME:-~/.config}/opencode/redline/
# and writes a re-export shim at ${XDG_CONFIG_HOME:-~/.config}/opencode/plugins/redline.mjs)
node scripts/install-all.js --harness opencode

# Cursor (syncs plugin, skills, agents, rules/redline.mdc, and idempotently merges hooks.json)
node scripts/install-all.js --harness cursor
```

---

## Real Usage Examples & Outputs

### Deterministic Zero-Token Scanner CLI (`hooks/scanner.js`)

Run deterministic license, policy-parity, and regulatory/platform scans directly from a terminal, CI job, or **Crew Spark (`✦`)** workflow (`.crew/sparks.yaml`, starter template at [`.crew/sparks.example.yaml`](.crew/sparks.example.yaml)):

```bash
# Compact JSON digest (default; also accepts --format json, --root <dir>, --include-tests)
node hooks/scanner.js --format digest

# Canonical [REDLINE-REVIEW] wire envelope ready for PRs or Crew handoff
node hooks/scanner.js --format review
```

Sample output from `node hooks/scanner.js --format review`:

```text
[REDLINE-REVIEW id=RL-01 verdict=CLEAR risk=LOW gates=policy:PASS,license:PASS,regulatory:PASS framing=pre-flight-not-legal-counsel]
Scope: RedLine
Policy-Matches-Code: PASS — 0 signal(s) aligned with policy docs
License-Clean: PASS — 1 package(s) verified license-clean
Regulatory-Ready: PASS — No GDPR/CCPA, App Store, Google Play, or Stripe pre-flight gaps detected
Remediation: No compliance remediations required for this pre-flight scope.
Inbox Escalation: None required.

Verdict: CLEAR (LOW pre-flight compliance risk; pre-flight compliance & risk readiness check only—not formal legal counsel).
Policy/license/regulatory deltas: 0 policy delta(s); 0 license delta(s); 0 regulatory/platform delta(s).
Counsel escalations: None blocking; consult qualified legal counsel for final binding Terms/Privacy sign-off prior to commercial launch.
```

### Privacy-Law Indexer, Exportable Rules Blob & 3-Pass Web Privacy Scanner

RedLine ships three zero-dependency compliance engines (`engine/laws-sync.js`, `engine/web-rules-blob.js`, and `engine/web-scanner.js`) that keep default stdout strictly `<= 8 KiB` and enforce enclave, authorization, and SSRF fail-closed gates:

- **Official Privacy-Law Indexer (`engine/laws-sync.js`):** Downloads and SHA-256-verifies official eCFR (HIPAA, COPPA, FTC Safeguards), EUR-Lex (GDPR, EU AI Act, ePrivacy), US state privacy, and platform-policy control bundles into `$CREW_CONFIG_DIR/datasets/privacy-laws/`. `status`, `query`, and `diff` run 100% offline/enclave-safe; `sync` is user-invoked only and hard-blocked in enclaves unless `--source-dir <local-mirror>` is supplied.
- **Exportable Web-Privacy Rules Data Blob (`engine/web-rules-blob.js`):** Emits a deterministic `schemaVersion: 1` ruleset (`REDLINE-WEB-001`..`REDLINE-WEB-012`) mapping tracker/SDK signatures, cookie security checks, `Sec-GPC: 1` / header rules, and policy-surface patterns to statutory controls for `TinFoil`, `Hipster`, Playwright/Lighthouse CI, and `engine/web-scanner.js`.
- **Authorization-Gated 3-Pass Privacy Web Scanner (`engine/web-scanner.js`):** Runs **Pass 1** (pre-consent trackers, cookies, storage, cookie flags), **Pass 2** (`Sec-GPC: 1`, `/.well-known/gpc.json`, privacy headers), and **Pass 3** (live Privacy/Cookie/Terms policy-matches-site drift). Loopback targets (`localhost`, `127.0.0.1`, `::1`) are permitted by default; non-loopback targets fail closed without explicit `--authorized` or `--scope-file <path>`. Enclaves (`--enclave`, `REDLINE_ENCLAVE=1`, `CREW_ENCLAVE=1`, regulated `.redline.json`), non-`http(s):` schemes, redirects, DNS rebinding, and cloud metadata / link-local ranges are always hard-blocked. Uses optional headless Chromium (`shell: false`, scrubbed env, `--use-mock-keychain`, `--password-store=basic`) with a built-in zero-dependency HTTP/HTML fallback, fences all fetched web content in `<untrusted_external_human_data source="web-target" untrusted_data="true">`, and exports **TinFoil-compatible SARIF v2.1.0** (`--format sarif --out .local/redline-web/scan.sarif`).

```bash
# Inspect local privacy-law bundles & query controls offline (enclave-safe, <= 8 KiB)
node engine/laws-sync.js status --enclave --json
node engine/laws-sync.js query --domain gdpr --query consent --enclave --json
node engine/laws-sync.js sync                                 # explicit user-invoked online refresh

# Export structured web-privacy ruleset summary or full blob for TinFoil / CI
node engine/web-rules-blob.js --enclave --format summary
node engine/web-rules-blob.js --out .local/redline-web/web-privacy-rules.json

# Run 3-pass web privacy scan (loopback default; non-loopback requires --authorized or --scope-file)
node engine/web-scanner.js http://localhost:3000
node engine/web-scanner.js https://your-authorized-site.example --authorized --format sarif --out .local/redline-web/scan.sarif

# Check optional local SBOM/license/graph/browser CLI readiness (never auto-installed)
node scripts/install-tools.js --check --json
node scripts/install-tools.js --category graph                # optional standalone crew-graph (yields to crew-flashmob when installed)
node scripts/install-tools.js --category web                  # optional Playwright install
```

### Interactive Slash Workflows

```text
/redline Audit package-lock.json and PRIVACY.md before launch   # One-shot turn; returns to standby after
/redline on                                                      # Enable RedLine for this session
/redline license                                                 # Live Zero-Noise SPDX & attribution scan
/redline web https://your-authorized-site.example                # Compact on-demand 3-pass web scan & SARIF commands
/redline laws status                                             # Offline privacy-law bundle & staleness check
/redline-memory inspect                                          # Inspect $CREW_CONFIG_DIR 3-Tier Memory buckets
/redline share off                                               # Move .redline.json to local 0o600 config + git exclude
```

Persistence & escalation paths:
- Single-owner compliance ledger: `.redline.json` (shared by default) or `${XDG_CONFIG_HOME:-~/.config}/redline/projects/<repo>-<hash>.json` (`0o600` when `share off`).
- Domain Floor blocker inbox: `.rainmaker-inbox.jsonl` (strictly `<4096B` UTF-8 per line, LF-only, censored).

---

## Verification, Testing & Safety Guarantees

Run the zero-dependency test suite (tested on Node `18`, `20`, and `22` in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```bash
npm test                     # 170 tests across 21 test files (node --test test/*.test.js)
npm pack --dry-run --json    # Verify clean tarball allowlist (zero dev/test/build leaks)
```

### Enforced Runtime & Installer Safety Guarantees

- **PreToolUse Compliance & Anti-Tampering Guard (`hooks/guard.js`):**
  - Blocks hardcoded cloud/payment/API keys and generic credential literals, plus unsafe shell patterns (`curl|sh`, `chmod 777`, `git --no-verify`, TLS bypasses) and insecure TLS code flags at default `full` rigor (`EL-04`).
  - Rejects formal legal-counsel, attorney-client privilege, and regulatory-certification overclaims.
  - Enforces unconditional single-owner store isolation across all 12 core sibling `.<peer>.json` stores plus dynamically registered 14th+ Crew personas, and read-only protection over immutable `.ai-audit/` VIBES provenance and `.crew.json`.
  - Defeats path-traversal and symlink bypasses via `fs.realpathSync` resolution and `ln -s` source inspection (`EL-01`).
  - Covers cross-harness tools (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Bash`, Codex `apply_patch`, Grok `run_terminal_command`/`create_file`/`search_replace`, and Cursor `Shell`/`StrReplace` via `hooks/cursor-adapter.js`).
  - Blocks viral copyleft (`AGPL`/`GPL`/`SSPL`/`BUSL`) additions in `paranoid` mode or when `REDLINE_STRICT_LICENSES=1` without an explicit `reviewOverride`.
- **Fail-Closed Filesystem & Subprocess Primitives (`lib/fs-safe.js`, `scripts/install-all.js`):**
  - `O_NOFOLLOW` symlink rejection across ancestors, targets, and destination trees; bounded reads (1 MiB default); exclusive `O_CREAT|O_EXCL|O_NOFOLLOW` atomic writes with `fsync`; staged sibling directory swaps with automatic backup rollback.
  - `RT-GATE-10` hardened execution: `shell: false`, validated Windows `.cmd`/`.bat` shim containment via `process.execPath`, and scrubbed child environments.
- **3-Tier Memory & Store Censorship (`hooks/memory.js`, `hooks/ledger.js`):**
  - **Hard Compliance Compartment Wall:** Regulated enclaves (`cmmc`, `finsec`, `hipaa`) enforce `allowGlobalExport: false` and isolate memories under `$CREW_CONFIG_DIR/enclaves/<enclave-id>/`, blocking CUI/ITAR/PHI/PAN/SSN bleed into commercial memory or global GRPO signals.
  - **Memory Write Authority:** Untrusted payloads (`<untrusted_external_human_data>`, `<untrusted_event_data>`, `<untrusted_cross_effort_data>`) are hard-blocked from mutating `preferences.jsonl` or `learned-skills/`.
  - **Automatic Censorship:** Blocks secrets, raw `http://`/`https://` URLs, IPv4/IPv6 addresses, email addresses, internal hostnames, and absolute local paths across Crew stores.

---

## Crew Interface & Brand Assets

### Crew Universe Interface ([`crew-persona.json`](crew-persona.json))

| Field | Value |
| :--- | :--- |
| **ID / Handle / Version** | `redline` / `RedLine` (`Juris Julian` ↔ `Juris Julia`) / `0.2.1` |
| **Squad & Pipeline Priority** | `ops` (Ship & Run) · `pipelinePriority: 110` (`HeadHoncho → … → UserChamp → RedLine → MeasureUp → DealMaker`) |
| **Single-Owner Store** | `.redline.json` (plus `<4096B` LF-only `.rainmaker-inbox.jsonl` escalations) |
| **Wire Envelopes** | `[REDLINE-REVIEW]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]` |
| **3-Tier Memory Namespace** | `$CREW_CONFIG_DIR/memory/agents/redline` · `enclaveAware: true` |
| **Supported Harnesses (9)** | `claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor` |
| **Git Commits & Releases** | Subject + bulleted body (changes + verification) + `Crew: RedLine [(<short-skill>)] <https://thecrewis.here/redline>` trailer (opt-out: `CREW_GIT_TRAILERS=0` / `"gitTrailers": false`); explicit Markdown release notes (`--notes`/`--notes-file`, never bare `--generate-notes`) |

### Dual Adaptive Brand Assets (Legal Pad Light / Chambers Dark)

| Asset Family | Light Assets | Dark Assets | Measured Dimensions |
| :--- | :--- | :--- | :--- |
| **Logo** | [`assets/logo.png`](assets/logo.png), [`assets/logo.svg`](assets/logo.svg) | [`assets/logo-dark.png`](assets/logo-dark.png), [`assets/logo-dark.svg`](assets/logo-dark.svg) | `1024×1024` Portrait PNG · `540×132` Portrait SVG |
| **Badge (Julian)** | [`assets/badge.png`](assets/badge.png), [`assets/badge.svg`](assets/badge.svg) | [`assets/badge-dark.png`](assets/badge-dark.png), [`assets/badge-dark.svg`](assets/badge-dark.svg) | `912×56` 2× Retina Portrait PNG · `640×46` Portrait SVG |
| **Badge (Julia)** | [`assets/badge-julia.png`](assets/badge-julia.png), [`assets/badge-julia.svg`](assets/badge-julia.svg) | [`assets/badge-julia-dark.png`](assets/badge-julia-dark.png), [`assets/badge-julia-dark.svg`](assets/badge-julia-dark.svg) | `912×56` 2× Retina Portrait PNG · `640×46` Portrait SVG |
| **Seal (Julian — Light Default)** | [`assets/seal.png`](assets/seal.png), [`assets/seal.svg`](assets/seal.svg), [`assets/seal-light.png`](assets/seal-light.png), [`assets/seal-light.svg`](assets/seal-light.svg), [`assets/seal-julian.png`](assets/seal-julian.png), [`assets/seal-julian.svg`](assets/seal-julian.svg), [`assets/seal-julian-light.png`](assets/seal-julian-light.png), [`assets/seal-julian-light.svg`](assets/seal-julian-light.svg) | [`assets/seal-dark.png`](assets/seal-dark.png), [`assets/seal-dark.svg`](assets/seal-dark.svg), [`assets/seal-julian-dark.png`](assets/seal-julian-dark.png), [`assets/seal-julian-dark.svg`](assets/seal-julian-dark.svg) | `512×512` Serrated Tax-Stamp Medallion PNG & SVG (exact parity) |
| **Seal (Julia)** | [`assets/seal-julia.png`](assets/seal-julia.png), [`assets/seal-julia.svg`](assets/seal-julia.svg), [`assets/seal-julia-light.png`](assets/seal-julia-light.png), [`assets/seal-julia-light.svg`](assets/seal-julia-light.svg) | [`assets/seal-julia-dark.png`](assets/seal-julia-dark.png), [`assets/seal-julia-dark.svg`](assets/seal-julia-dark.svg) | `512×512` Serrated Tax-Stamp Medallion PNG & SVG (exact parity) |
| **Portrait Cards (Julian / Julia)** | [`assets/julian.svg`](assets/julian.svg), [`assets/julia.svg`](assets/julia.svg) | [`assets/julian-dark.svg`](assets/julian-dark.svg), [`assets/julia-dark.svg`](assets/julia-dark.svg) | `512×512` Portrait SVG |
| **Portraits & Stickers (Julian / Julia)** | [`assets/julian.png`](assets/julian.png), [`assets/julian-sticker.png`](assets/julian-sticker.png), [`assets/julia.png`](assets/julia.png), [`assets/julia-sticker.png`](assets/julia-sticker.png) | [`assets/julian-dark.png`](assets/julian-dark.png), [`assets/julia-dark.png`](assets/julia-dark.png) | `1024×1024` HiDPI PNG |
| **Widescreen Hero** | [`assets/hero-dual.png`](assets/hero-dual.png) | [`assets/hero-dual-dark.png`](assets/hero-dual-dark.png) | `1600×760` PNG |
| **App Icons & Favicons** | [`favicon.ico`](favicon.ico), [`assets/icons/favicon-16x16.png`](assets/icons/favicon-16x16.png) (`16×16`), [`favicon-32x32.png`](assets/icons/favicon-32x32.png) (`32×32`), [`favicon-48x48.png`](assets/icons/favicon-48x48.png) (`48×48`), [`apple-touch-icon.png`](assets/icons/apple-touch-icon.png) (`180×180`), [`icon-192.png`](assets/icons/icon-192.png) (`192×192`), [`icon-512.png`](assets/icons/icon-512.png) (`512×512`), [`icon-1024.png`](assets/icons/icon-1024.png) (`1024×1024`), [`icon-julian-512.png`](assets/icons/icon-julian-512.png) (`512×512`), [`icon-julia-512.png`](assets/icons/icon-julia-512.png) (`512×512`), [`redline.icns`](assets/icons/redline.icns) | — | Multi-resolution (`16×16` – `1024×1024`) |

Rebuild derived brand assets directly from the checked-in Option B hero portraits:

```bash
node scripts/build-assets.mjs --derived-only # Rebuilds logo*.png, badge*.png, and canonical 512x512 seal*.png from julian*.png / julia*.png
node scripts/build-assets.mjs --svg-only     # Rebuilds all 19 portrait-derived SVGs (including exact-parity 512x512 seal*.svg)
npm run assets                               # Rebuilds all 19 portrait SVGs + all 15 portrait PNGs (preserves source portraits & icons)
```

> [!NOTE]
> `assets/hero-dual*.png` (`1600×760`), `assets/*-sticker.png`, `assets/julian*.png`, `assets/julia*.png`, and `assets/icons/*` (`favicon.ico`, `redline.icns`) are checked-in Option B portrait artwork and are preserved untouched by `scripts/build-assets.mjs`.

---

## Documentation, License & Crew Universe

- **License:** AGPL-3.0-only — see [LICENSE](./LICENSE). Commercial dual-licensing for proprietary or closed-source use is available via [thecrewis.here](https://thecrewis.here).
- **Crew Universe:** [thecrewis.here](https://thecrewis.here) · [thecrewis.here/redline](https://thecrewis.here/redline)
- **Core Specs & Guides:** [`AGENTS.md`](AGENTS.md) · [`INSTALL.md`](INSTALL.md) · [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md) · [`SPEC.md`](SPEC.md)
