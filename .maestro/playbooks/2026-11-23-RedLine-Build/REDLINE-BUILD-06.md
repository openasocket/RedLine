# RedLine Build Phase 6: 8-Harness Installer & Full Verification Test Suite

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Builds the cross-platform 8-harness installer with coexistence safety and authors exhaustive unit, security, memory-compartment, anti-poisoning, and portability tests." -->

Sequential order: Phase 6 of 6 (final build & verification phase).

- [ ] Create cross-platform 8-harness installer `scripts/install-all.js` (chmod `+x`):
  - Auto-discovers installed local harnesses across macOS, Linux, and Windows (`Claude Code`, `OpenAI Codex`, `GitHub Copilot CLI`, `Grok CLI`, `Antigravity CLI`, `Gemini CLI`, `Pi / Oh My Pi`, `OpenCode / Kilo Code`) without hardcoding any user paths.
  - Copies only clean tracked plugin files (`SYNC_ITEMS`: `AGENTS.md`, `README.md`, `SPEC.md`, `CREW_PROTOCOL.md`, `LICENSE`, `package.json`, `plugin.json`, `gemini-extension.json`, `.claude-plugin`, `.codex-plugin`, `.github`, `.grok-plugin`, `.opencode`, `pi-extension`, `agents`, `skills`, `hooks`, `templates`, `.crew`).
  - Preserves multi-plugin coexistence across all 13 Crew Universe plugins (e.g., safely merging `enabledPlugins["redline@redline"] = true` in Claude settings and merging `"redline"` into Grok's `[plugins] enabled = [...]` array via `mergeGrokEnabledPluginsToml` without clobbering sibling Crew plugins).
  - Supports `--dry-run` and `--check` flags for safe automated testing without mutating the host machine's real home directory, and exports testable helper functions (`mergeGrokEnabledPluginsToml`, `copyTreeFiltered`, `findBinaryOnPath`).

- [ ] Create `test/hooks.test.js` covering core hooks, compliance scanners, guard enforcement, and Crew interop:
  - Test `hooks/lib.js`: level/persona normalization (`julian`/`julia`), per-session hashed state isolation, guard stats recording.
  - Test `hooks/ensemble.js`: solo mode vs. multi-peer 13-persona ensemble leader election and footer adaptation.
  - Test `hooks/ledger.js`: `.redline.json` censorship (blocks secrets, URLs, IPs, emails, internal hostnames, local absolute paths), framing validation, `share off` → `share on` round-trip in an isolated temp git repo, `.rainmaker-inbox.jsonl` P0 escalation without touching `.rainmaker.json`.
  - Test `hooks/scanner.js`:
    - License scanner detects `GPL-3.0-only`, `AGPL-3.0-only`, `SSPL-1.0`, `UNLICENSED` in resolved lockfiles while passing `MIT`/`Apache-2.0`/`ISC` and checking `NOTICE` preservation.
    - Policy-vs-code parity scanner flags undocumented analytics/AI SDKs vs. `PRIVACY.md` and passes when disclosed.
    - Regulatory/platform scanner flags missing deletion/opt-in consent and raw PAN logging, and `[REDLINE-REVIEW]` formatter includes mandatory pre-flight disclaimer (never legal counsel).
  - Test `hooks/guard.js`: blocks hardcoded secrets, VIBES `.ai-audit/` file & shell tampering (including `..` path traversal), `REDLINE_ROLE=worker` edits to `.redline.json`, uncensored Crew store writes, formal legal-counsel/certification overclaims, and paranoid-mode viral license & unsafe shell patterns.
  - Test `hooks/prompt.js`, `hooks/session-start.js`, and `hooks/subagent-start.js` end-to-end via child process stdin/stdout JSON checks.

- [ ] Create `test/memory.test.js` covering the full 3-Tier Memory contract:
  - Tier 1 bounds enforcement (`preferences <= 24`, `insights <= 32`, `learnedSkills <= 16`, `deadEnds <= 24`), `HYPERAGENT` `supersedes` resolution, `INV-15` dead-end deduplication, staleness decay (respecting `pinned: true`), and human controls (`list`, `pin`, `edit`, `forget`, `reset`).
  - Tier 2 **Hard Compliance Compartment Wall**: prove regulated memories (`cmmc`, `finsec`, `hipaa`) and text containing CUI/PHI/PAN markers are strictly blocked from exporting to `commercial` workspaces or global caches; also verify `hooks/guard.js` rejects regulated-to-commercial leaks in `.redline.json`.
  - Tier 3 **Anti-Memory-Poisoning Gate**: prove payloads wrapped in `<untrusted_external_human_data>`, `<untrusted_event_data>`, or `<untrusted_cross_effort_data>` (or `source: "untrusted"`) are hard-blocked from mutating `preferences` or `learnedSkills` in both `hooks/memory.js` and `hooks/guard.js`.
  - Tier 3 GRPO passive scoring updates and deviation-driven injection staying strictly within token budget (`<= 1,500` tok default / `<= 2,500` tok max).

- [ ] Create `test/portable.test.js` covering 8-harness parity, ruleset parity, Crew Spark naming, and zero local paths:
  - Assert `hooks/hooks.json` does NOT exist and `hooks/claude-hooks.json` DOES exist; assert `plugin.json`, `skills/plugin.json`, `.github/plugin/plugin.json` have NO `hooks` key; assert `.claude-plugin/plugin.json` and `.codex-plugin/plugin.json` reference `hooks/claude-hooks.json`; assert `gemini-extension.json` has `contextFileName: "AGENTS.md"`.
  - Assert complete target repository layout matches `SPEC.md`.
  - Assert `AGENTS.md` and `skills/redline/SKILL.md` body after YAML frontmatter are byte-for-byte identical, `<= 110` lines, include required Juris Jules & pre-flight not-legal-counsel clauses, and contain zero forbidden harness strings (`CLAUDE_PLUGIN_ROOT`, `hookSpecificOutput`).
  - Assert the exact shared pitch string matches verbatim across `package.json`, all 8 harness manifests, and `README.md`.
  - Assert `templates/sparks.yaml` uses Crew Spark (`✦`) / `{{SPARK_*}}` conventions (and no legacy Cue naming in primary docs/templates).
  - Assert ZERO local home directory paths (`/Users/...`, `/home/...` with real usernames) or local dev folder names exist in ANY tracked file across the repo.
  - Test `scripts/install-all.js` `mergeGrokEnabledPluginsToml` and `--dry-run` in a temp `HOME` directory to verify clean multi-plugin coexistence.

- [ ] Run full verification suite (`npm test` and `node scripts/install-all.js --dry-run`) and fix any failures until 100% green:
  - Run `npm test` (must exit 0 with 100% passing tests across `test/hooks.test.js`, `test/memory.test.js`, and `test/portable.test.js`).
  - Run `node scripts/install-all.js --dry-run` (must exit 0 cleanly).
  - Run `git status` and a repo-wide secret & local-path grep check to confirm the workspace is clean, censored, and ready to commit.

## Manual Follow-Up (not executed by Auto Run)

- Run `node scripts/install-all.js` when ready to register `RedLine` across your local AI coding harnesses.
- Optionally generate persona artwork assets (`Legal Pad Light` / `Chambers Dark` Didot `C✦` badges and Julian/Julia portraits) under `assets/` and link them in `README.md`.
