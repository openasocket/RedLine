# RedLine Build Phase 1: Specification, Package & 8-Harness Manifests

<!-- MAESTRO:MODEL tier="medium" effort="medium" reason="Scaffolds SPEC.md, LICENSE, package.json, Crew Universe links, initial .redline.json store, and deterministic 8-harness plugin manifests from locked identity specs." -->

Sequential order: Phase 1 of 6 (foundation for skills, hooks, memory, installer, and tests).
Locked Persona Identity:
- Handle / Repo: `RedLine` (`/redline`), `openasocket/RedLine`
- Alter-Ego Pair: **Juris Jules** (`Julian` ↔ `Julia`, default `julian`)
- Role & Squad: Ship & Run — Legal, Privacy & Platform Policy (Terms/Privacy vs. code parity, OSS license hygiene, GDPR/CCPA, App Store / Stripe rules)
- Visual Theme Posture: Dual Adaptive (`Legal Pad Light` default / `Chambers Dark`, Didot `C✦` / `Crew✦` house harmony)
- 3 Non-Negotiable Gates: `Policy-Matches-Code · License-Clean · Regulatory-Ready`
- Single-Owner Store: `.redline.json` | Canonical Wire Block: `[REDLINE-REVIEW]` | Automation: **Crew Spark (`✦`)** (`.crew/sparks.yaml`, `crew spark`)
- Shared Pitch (use verbatim across all manifests and `README.md`):
  `Pre-flight legal, privacy, OSS license, and platform-policy risk readiness that keeps Policies matched to Code, dependencies License-Clean, and launches Regulatory-Ready without ever masquerading as formal legal counsel.`
- Special Rule: Always framed as pre-flight compliance/risk readiness — never formal legal counsel or regulatory certification. Never include absolute local filesystem paths in any tracked file.

- [ ] Create `SPEC.md` and `LICENSE` (MIT) in the repository root:
  - `SPEC.md` must document the complete `RedLine` target repository layout, zero-dependency Node `>=18` runtime contract, `.redline.json` single-owner schema, 3-Tier Memory architecture (`preferences`, `insights`, `learnedSkills`, `deadEnds`, Hard Compliance Compartment Wall, Anti-Memory-Poisoning Gate), `[REDLINE-REVIEW]` wire envelope, Crew Spark (`✦`) `.crew/sparks.yaml` integration, `PreToolUse` guard rules, 8-harness portability matrix, and verification acceptance criteria (`npm test` passing, `AGENTS.md === skills/redline/SKILL.md` body `<= 110` lines, zero local paths).
  - `LICENSE` must be a standard MIT license for `RedLine contributors`.

- [ ] Create `package.json`, `plugin.json`, `skills/plugin.json`, and `gemini-extension.json` using the exact shared pitch verbatim:
  - `package.json`: `"name": "redline"`, `"version": "0.1.0"`, `"private": true`, `"license": "MIT"`, `"repository": "https://github.com/openasocket/RedLine"`, `"engines": { "node": ">=18" }`, `"pi": "./pi-extension/index.js"`, `"bin": { "redline-sync": "./scripts/install-all.js" }`, `"scripts": { "test": "node --test test/*.test.js", "sync": "node scripts/install-all.js", "install:all": "node scripts/install-all.js" }`.
  - `plugin.json`: `{ "name": "redline", "description": "<SHARED_PITCH>", "skills": "./skills" }` (must NOT contain a `hooks` key).
  - `skills/plugin.json`: `{ "name": "redline", "description": "<SHARED_PITCH>", "skills": "." }` (must NOT contain a `hooks` key).
  - `gemini-extension.json`: `{ "name": "redline", "version": "0.1.0", "description": "<SHARED_PITCH>", "contextFileName": "AGENTS.md" }`.

- [ ] Create Claude Code, OpenAI Codex, GitHub Copilot CLI, and Grok CLI plugin manifests using the exact shared pitch verbatim:
  - `.claude-plugin/plugin.json`: `name: "redline"`, `version: "0.1.0"`, `description: "<SHARED_PITCH>"`, `author: { "name": "redline contributors" }`, `keywords: ["legal-readiness", "privacy-parity", "oss-license", "gdpr", "ccpa", "platform-policy", "crew-universe", "vibes"]`, `hooks: ["./hooks/claude-hooks.json"]`.
  - `.claude-plugin/marketplace.json`: Claude marketplace schema (`$schema`, `name: "redline"`, `description: "<SHARED_PITCH>"`, `owner: { "name": "redline contributors" }`, `plugins: [{ "name": "redline", "description": "<SHARED_PITCH>", "source": "./", "category": "productivity" }]`).
  - `.codex-plugin/plugin.json`: `name: "redline"`, `version: "0.1.0"`, `description: "<SHARED_PITCH>"`, `skills: "./skills/"`, `hooks: "./hooks/claude-hooks.json"`.
  - `.github/plugin/plugin.json`: `name: "redline"`, `version: "0.1.0"`, `description: "<SHARED_PITCH>"`, `skills: "skills/"` (must NOT contain a `hooks` key).
  - `.github/copilot-instructions.md`: concise Copilot adapter referencing `AGENTS.md`, the 3 Gates (`Policy-Matches-Code · License-Clean · Regulatory-Ready`), `.redline.json`, `[REDLINE-REVIEW]`, and the pre-flight risk readiness (not formal legal counsel) invariant.
  - `.grok-plugin/marketplace.json`: `name: "redline"`, `plugins: [{ "name": "redline", "description": "<SHARED_PITCH>", "source": "./skills", "category": "productivity" }]`.

- [ ] Create OpenCode/Kilo Code and Pi/Oh My Pi adapters plus repo-safe Universe & initial store manifests:
  - `.opencode/plugins/redline.mjs`: ESM adapter that loads `AGENTS.md` / `skills/redline/SKILL.md` and `.redline.json` context cleanly with zero external dependencies and registers `/redline` & `/jules` guidance.
  - `pi-extension/index.js`: CommonJS Pi / Oh My Pi extension exposing status badge (`RedLine: full (Julian)`), `/redline` and `/jules` commands (`lite|full|paranoid|off`, `persona julian|julia`, `memory`, `share on|off`), and pre-flight disclaimer banner.
  - `.crew/universe-links.json`: repo-safe Universe topology manifest (`schemaVersion: 1`, `projectSlug: "redline"`, `teamGroup: "THE CREW"`, `role: "persona-plugin"`, `squad: "ship-and-run"`, `canonicalAgentName: "RedLine-AntiGravity"`, `harness: "antigravity"`, `upstreamDeps: ["crew-app"]`, `downstreamSubscribers: []`, `canonContracts: ["crew-persona-contract-v1", "crew-wire-protocol-v1", "crew-3-tier-memory-v1", "crew-spark-v1", "brand-typography-didot"]` — zero secrets, zero URLs, zero local paths).
  - `.redline.json`: sanitized initial single-owner compliance store for this repository (`shared: true`, `persona: "julian"`, `framing: "pre-flight-risk-readiness-not-legal-counsel"`, `compartment: { "tier": "commercial", "enclaveId": "default", "allowGlobalExport": true }`, `licensePolicy` with standard permissive allowlist and copyleft blocklist, empty `subprocessors`, `policyParity`, `reviews`, and initialized 4-bucket `memory`). Verify every JSON file parses cleanly via `node -e` with zero local paths or secrets.
