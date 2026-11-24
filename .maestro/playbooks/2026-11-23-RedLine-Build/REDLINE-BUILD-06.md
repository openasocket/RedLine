# RedLine Build Phase 6: Vendored Visual Assets, Hermetic 8-Harness Installer & Full Verification Test Suite

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Generates vendored dual-adaptive Legal Pad Light & Chambers Dark brand assets for Julian and Julia, builds the hardened RT-GATE-10 8-harness installer with cache pruning, and authors exhaustive unit, security, enclave-memory, and portability tests." -->

Sequential order: Phase 6 of 6 (final build & verification phase).

- [x] Create zero-dependency brand asset generator `scripts/build-assets.mjs`, run it to vendor all visual `assets/` + `favicon.ico`, and wire light/dark header visuals into `README.md`:
  - `scripts/build-assets.mjs`: Pure Node.js (`node:fs`, `node:path`, `node:zlib` — zero external npm or Python dependencies) generating clean, high-contrast **Dual Adaptive** brand assets harmonized with Crew's Didot `C✦` / `Crew✦` mark in **Legal Pad Light** (`#FDFBF3` warm legal-pad ivory, `#B91C1C` crimson redline ink, `#1C1917` walnut charcoal, `#B45309` brass seal) and **Chambers Dark** (`#141210` deep mahogany obsidian, `#EF4444` redline crimson, `#F5F0E6` parchment, `#D97706` antique gold) for **both alter-egos (`julian` & `julia`)**:
    - Root: `favicon.ico` (multi-res 16/32/48 ICO)
    - Logos: `assets/logo.svg`, `assets/logo.png`, `assets/logo-dark.svg`, `assets/logo-dark.png`
    - Alter-Ego Emblems: `assets/julian.svg`, `assets/julian.png`, `assets/julian-dark.svg`, `assets/julian-dark.png`, `assets/julia.svg`, `assets/julia.png`, `assets/julia-dark.svg`, `assets/julia-dark.png`
    - Badges: `assets/badge.svg`, `assets/badge.png`, `assets/badge-dark.svg`, `assets/badge-dark.png`, `assets/badge-julia.svg`, `assets/badge-julia.png`, `assets/badge-julia-dark.svg`, `assets/badge-julia-dark.png`
    - Seals: `assets/seal.svg`, `assets/seal.png`, `assets/seal-dark.svg`, `assets/seal-dark.png`, `assets/seal-julia.svg`, `assets/seal-julia.png`, `assets/seal-julia-dark.svg`, `assets/seal-julia-dark.png`
    - Icons: `assets/icons/favicon-16x16.png`, `assets/icons/favicon-32x32.png`, `assets/icons/favicon-48x48.png`, `assets/icons/apple-touch-icon.png`, `assets/icons/icon-192.png`, `assets/icons/icon-512.png`, `assets/icons/icon-1024.png`, `assets/icons/redline.icns`
  - Run `node scripts/build-assets.mjs` and verify every generated SVG, PNG (valid PNG magic header `\x89PNG`), ICO, and ICNS file is non-empty.
  - Update the top of `README.md` to embed a GitHub-adaptive `<picture>` logo (`assets/logo-dark.svg` for `prefers-color-scheme: dark`, `assets/logo.svg` default) cleanly above the title while keeping the verbatim shared pitch intact.
  - *Completed:* Created pure-Node zero-dependency `scripts/build-assets.mjs` (`node:fs`, `node:path`, `node:url`, `node:zlib`), generated and verified all 37 Dual Adaptive Legal Pad Light & Chambers Dark brand assets for Julian & Julia (`favicon.ico`, logos, emblems, badges, seals, PNG icon sizes, and `redline.icns` with valid PNG/ICO/ICNS headers), and wired the GitHub-adaptive `<picture>` header logo into `README.md`.

- [x] Create hermetic cross-platform 8-harness installer `scripts/install-all.js` (chmod `+x`):
  - Auto-discovers installed local harnesses across macOS, Linux, and Windows (`Claude Code`, `OpenAI Codex`, `GitHub Copilot CLI`, `Grok CLI`, `Antigravity CLI`, `Gemini CLI`, `Pi / Oh My Pi`, `OpenCode / Kilo Code`) without hardcoding user paths.
  - Copies only clean tracked plugin files (`SYNC_ITEMS`: `AGENTS.md`, `README.md`, `SPEC.md`, `CREW_PROTOCOL.md`, `LICENSE`, `package.json`, `plugin.json`, `gemini-extension.json`, `.claude-plugin`, `.codex-plugin`, `.github`, `.grok-plugin`, `.opencode`, `pi-extension`, `agents`, `skills`, `hooks`, `templates`, `.crew`, `assets`, `favicon.ico`).
  - **Hardened execution (`RT-GATE-10`, zero shell interpolation):**
    - Always spawn child processes with **`shell: false`** and `scrubChildEnv(env)` stripping dangerous variables (`NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `GIT_SSH_COMMAND`, etc.).
    - Implement `resolveCmdShim(cmdPath)` and `buildSafeSpawnSpec(binPath, args)` to safely resolve Windows npm `.cmd`/`.bat` shims (`"%dp0%\..."` / `"%~dp0\..."`) to a contained Node script under the shim's base directory and execute via `process.execPath` (`shell: false`), rejecting NUL/CR/LF control characters, trailing dots/spaces, shell metacharacters, `..` traversal, and unresolvable `.cmd` shims.
  - **Hardened Grok TOML merge & multi-plugin coexistence:**
    - Implement `mergeGrokEnabledPluginsToml(tomlContent, pluginId)` validating plugin IDs strictly against **`/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/`** (single-line AND multi-line `enabled = [...]` arrays, comment stripping outside quotes, collapsing duplicate `enabled = [...]` lines so sibling Crew plugins never clobber each other).
    - Merge `enabledPlugins["redline@redline"] = true` in Claude `settings.json` and `[marketplaces.redline]` / `[plugins."redline@redline"]` in Codex `config.toml` without clobbering sibling Crew plugins.
  - **Superseded cache-version pruning:**
    - Prune old cached versions in Claude Code (`~/.claude/plugins/cache/redline/redline/<old-version>`), OpenAI Codex (`~/.codex/plugins/cache/redline/redline/<old-version>` plus stale `plugin-install-*` temp directories), and duplicate Grok folders/registry keys (`~/.grok/installed-plugins/redline-*`) after syncing the current version.
  - Support `--dry-run`, `--check`, `--json`, and `--no-pull` flags without mutating the real host `$HOME`, and export testable helpers (`resolveCmdShim`, `buildSafeSpawnSpec`, `scrubChildEnv`, `mergeGrokEnabledPluginsToml`, `copyTreeFiltered`, `findBinaryOnPath`, `syncAllHarnesses`, `formatSyncReport`).
  - *Completed:* Created executable zero-dependency `scripts/install-all.js` with cross-platform 8-harness auto-discovery, filtered `SYNC_ITEMS` copying, `RT-GATE-10` hardened subprocess specs (`shell: false`, `scrubChildEnv`, `%dp0%`/`%~dp0` `.cmd`/`.bat` shim containment via `process.execPath`), quote-aware multi-line `mergeGrokEnabledPluginsToml` + peer-safe Claude/Codex config merges, superseded cache-version pruning across Claude/Codex/Grok, `--dry-run`/`--check`/`--json`/`--no-pull` CLI flags, and all exported testable helpers.

- [ ] Create `test/hooks.test.js` covering core hooks, exact 13-persona ensemble, wire envelopes, compliance scanners, guard enforcement, and read-only VIBES interop:
  - Test `hooks/lib.js`: level/persona normalization (`julian`/`julia`), `crewConfigDir(env)` defaulting to `~/.config/crew`, per-session hashed state isolation, guard stats recording.
  - Test `hooks/ensemble.js`: assert `CREW_PIPELINE_ORDER` matches the **exact canonical 13-persona array** (`['headhoncho', 'rainmaker', 'propellerhead', 'neckbeard', 'hipster', 'edgelord', 'infrasmith', 'storyteller', 'cloutchaser', 'userchamp', 'redline', 'measureup', 'dealmaker']`), solo mode vs. multi-peer ensemble leader election (`headhoncho` beats `redline`; `redline` beats `measureup`/`dealmaker`), and footer adaptation.
  - Test `hooks/ledger.js`: `.redline.json` censorship (blocks secrets, URLs, IPs, emails, internal hostnames, local absolute paths), framing validation, `share off` → `share on` round-trip in isolated temp git repo, `.rainmaker-inbox.jsonl` `< 4096`B LF-only P0 escalation without touching `.rainmaker.json`, `formatCrewPushback` (`[CREW-PUSHBACK id=... from=redline severity=hard-block|critical|strategic]` including non-overridable Domain Floor note), `formatCrewSync` (`[CREW-SYNC ...]`), read-only `readVibesSummary` on mock `.ai-audit/`, `resolveSparkConfigPath` (`.crew/sparks.yaml` primary + `.maestro/cue.yaml` fallback), and `formatLedgerContext` strictly `<= 800` estimated tokens.
  - Test `hooks/scanner.js`:
    - Compound SPDX evaluator: `(MIT OR GPL-3.0-only)` ALLOWED vs `(MIT AND GPL-3.0-only)` BLOCKED; detects `GPL-3.0-only`, `AGPL-3.0-only`, `SSPL-1.0`, `BUSL-1.1`, `NonCommercial`, `UNLICENSED` in resolved lockfiles & model cards while passing `MIT`/`Apache-2.0`/`ISC` and flagging missing `NOTICE` attribution.
    - Policy-vs-code parity scanner flags undocumented analytics/AI SDKs vs `PRIVACY.md`, skips `test/` fixtures by default, and passes when disclosed.
    - Regulatory/platform scanner flags soft-delete-only traps, missing opt-in consent, raw PAN logging, missing Stripe webhook verification, and formats Zero-Noise digest (`<= 800` tok) + `[REDLINE-REVIEW ... framing=pre-flight-not-legal-counsel]` + `[CREW-PUSHBACK]` on `BLOCK`.
  - Test `hooks/guard.js`: blocks hardcoded secrets, immutable VIBES `.ai-audit/` AND `.crew.json` tampering (file tools + Bash + `..` traversal), single-owner `.redline.json` (`REDLINE_ROLE=worker` & `CREW_ACTIVE_PERSONA=neckbeard`) and sibling `.<peer>.json` (`CREW_ACTIVE_PERSONA=redline`), uncensored Crew stores, oversized (`>= 4096B`) or CRLF `.rainmaker-inbox.jsonl`, formal legal-counsel/certification overclaims, and paranoid-mode viral license & unsafe shell patterns.
  - Test `hooks/prompt.js`, `hooks/session-start.js`, and `hooks/subagent-start.js` E2E via child process stdin/stdout JSON checks (verifying compact store digest `<= 800` tok, memory digest cap, and `/redline memory inspect|pin|edit|forget|reset`).

- [ ] Create `test/memory.test.js` covering the canonical `$CREW_CONFIG_DIR` 3-Tier Memory contract:
  - Use an isolated temp `CREW_CONFIG_DIR` to verify EXACT canonical paths: `memory/agents/redline/{preferences.jsonl,insights.jsonl,learned-skills/<slug>.md,dead-ends.jsonl}`, `memory/teams/<team-slug>/{canon-truth.json,causal-graph.jsonl}`, `memory/grpo-signals.jsonl`, and regulated `enclaves/<enclave-id>/{memory/agents/redline/,team-memory/,grpo-signals.jsonl}`.
  - Verify Unified Record Envelope fields, `< 4096`B LF-only JSONL formatting, and path-traversal rejection on malformed `enclaveId`/`teamSlug`/`slug` (`../escape`).
  - Verify Tier 1 bounds (`preferences <= 24`, `insights <= 32`, `learned-skills <= 16`, `dead-ends <= 24`), `HYPERAGENT` `supersedes` resolution, `INV-15` dead-end deduplication, staleness decay (preserving `pinned: true`), and Inspector controls (`inspect`, `pin`, `edit`, `forget`, `reset`).
  - Verify Tier 2 **Hard Compliance Compartment Wall**: regulated memories (`cmmc`, `finsec`, `hipaa`) and payloads with CUI/ITAR/PHI/PAN/SSN markers stay strictly inside `enclaves/<enclave-id>/` and are hard-blocked from exporting into commercial `memory/` or global `grpo-signals.jsonl`; also verify `hooks/guard.js` rejects regulated-to-commercial writes.
  - Verify Tier 3 **Memory Write Authority (Anti-Memory-Poisoning Gate)**: payloads wrapped in `<untrusted_external_human_data>`, `<untrusted_event_data>`, or `<untrusted_cross_effort_data>` (or `trustTier: "untrusted"`) are hard-blocked from mutating `preferences.jsonl` or `learned-skills/` in both `hooks/memory.js` and `hooks/guard.js`.
  - Verify Tier 3 GRPO passive scoring appends `< 4096`B LF-only records to the scope-correct `grpo-signals.jsonl` and Deviation-Driven injection stays strictly within token budget (`<= 1,500` tok default / `<= 2,500` tok hard ceiling).

- [ ] Create `test/portable.test.js` covering 8-harness parity, vendored assets, ruleset parity, Crew Spark, installer hardening, and zero local paths:
  - Assert `hooks/hooks.json` does NOT exist and `hooks/claude-hooks.json` DOES exist; assert `plugin.json`, `skills/plugin.json`, `.github/plugin/plugin.json` have NO `hooks` key; assert `.claude-plugin/plugin.json` and `.codex-plugin/plugin.json` reference `hooks/claude-hooks.json`; assert `.grok-plugin/marketplace.json` has `source: "./skills"`; assert `gemini-extension.json` has `contextFileName: "AGENTS.md"`; assert `pi-extension/package.json` has `"type": "module"`; dynamically `import()` both `pi-extension/index.js` and `.opencode/plugins/redline.mjs` to prove clean ESM loading!
  - Assert complete target repository layout matches `SPEC.md`, including ALL vendored visual `assets/` (Julian & Julia + Legal Pad Light & Chambers Dark logos, badges, seals, icons) and `favicon.ico` (each non-empty).
  - Assert `AGENTS.md` and `skills/redline/SKILL.md` body after YAML frontmatter are byte-for-byte identical, `<= 110` lines, include required Juris Jules & pre-flight not-legal-counsel clauses, and contain zero forbidden harness strings (`CLAUDE_PLUGIN_ROOT`, `hookSpecificOutput`).
  - Assert the exact shared pitch string matches verbatim across `package.json`, all 8 harness manifests, and `README.md`.
  - Assert `templates/sparks.yaml` uses canonical Crew Spark (`✦`) / `{{SPARK_*}}` conventions (never branding Crew's system as "Crew Cue").
  - Assert ZERO local home directory paths (`/Users/<name>`, `/home/<name>`) or local workspace names exist in ANY tracked file across the repo.
  - Test `scripts/install-all.js` hermetically:
    - `resolveCmdShim` & `buildSafeSpawnSpec` (`RT-GATE-10`: valid npm `.cmd` shim resolves to `process.execPath` with `shell: false`; escaping `..` shim, metacharacters `&|;^%`, trailing dots/spaces, and control chars rejected).
    - `mergeGrokEnabledPluginsToml` (`^[a-z0-9-]+$` enforcement, single-line & multi-line arrays, comments, duplicate collapse, invalid ID rejection).
    - Superseded cache-version pruning across isolated temp `HOME` for Claude Code, OpenAI Codex (`old-ver` + `plugin-install-*`), and Grok duplicate folders/registry entries, plus `--dry-run --json --no-pull`.

- [ ] Run full verification suite (`npm test` and `node scripts/install-all.js --dry-run --json --no-pull`) and fix any failures until 100% green:
  - Run `npm test` (must exit 0 with 100% passing tests across `test/hooks.test.js`, `test/memory.test.js`, and `test/portable.test.js`).
  - Run `node scripts/install-all.js --dry-run --json --no-pull` (must exit 0 cleanly with valid JSON output).
  - Run `git status` and a repo-wide secret & local-path grep check to confirm the workspace is clean, censored, and ready to commit.

## Manual Follow-Up (not executed by Auto Run)

- Run `node scripts/install-all.js` when ready to register `RedLine` across your local AI coding harnesses.
