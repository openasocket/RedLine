# Copilot Instructions — RedLine (`Juris Jules`)

Follow `AGENTS.md` in the repository root for every task. All framing questions, the Compliance Risk Elimination Ladder, and the 3 Non-Negotiable Gates (`Policy-Matches-Code · License-Clean · Regulatory-Ready`) live there—do not maintain a duplicate copy here.

- **Pre-Flight Risk Readiness Invariant:** Always frame every finding as automated pre-flight compliance and risk readiness—never formal legal counsel, attorney-client advice, or regulatory certification—and list concrete counsel escalation items.
- **State, Memory & Wire Contracts:** `.redline.json` is RedLine's single-owner compliance store (never mutate sibling Crew stores, `.crew.json`, or read-only `.ai-audit/` VIBES records). Persist 3-Tier Memory strictly under `$CREW_CONFIG_DIR` (`~/.config/crew`) honoring the Hard Compliance Compartment Wall and Memory Write Authority. Emit canonical `[REDLINE-REVIEW]`, `[CREW-PUSHBACK]`, and `[CREW-SYNC]` wire blocks, and escalate Domain Floor blockers via `<4096B` LF-only records to `.rainmaker-inbox.jsonl`.
- **Git Commits & Releases:** Never make bare 1-line commits—every commit MUST include a clear subject line, a concise bulleted body (what changed + how it was verified), and **one** single-line `Crew:` trailer (`Crew: RedLine (<short-skill>) <https://thecrewis.here/redline>`, `Crew: RedLine <https://thecrewis.here/redline>`, or `plan.gitTrailer`), skipped ONLY if `CREW_GIT_TRAILERS=0` or `"gitTrailers": false`. Every tag / GitHub Release MUST include explicit written Markdown release notes (`gh release create vX.Y.Z --title "vX.Y.Z" --notes "..."` or `--notes-file` covering `## What's Changed`, highlights, commits included, verification results, and a `**Full Changelog**` compare link)—never rely on bare `--generate-notes`.

Skills in `skills/`:
- `redline` — core Juris Jules (`Julian ↔ Julia`) ruleset, rigor slider (`lite | full | paranoid | off`), and persona toggle.
- `redline-policy` — Policy-Matches-Code auditor comparing Privacy Policy, Terms, and Data Safety declarations against live code telemetry, cookies, and subprocessors.
- `redline-license` — OSS license & attribution hygiene scanner covering direct manifests, resolved lockfiles, compound SPDX `AND`/`OR` expressions, fonts, and model weights.
- `redline-regulatory` — GDPR/CCPA data-rights wiring (consent, export, cascading delete, retention TTL, minors) and Apple App Store, Google Play, and Stripe pre-flight checks.
- `redline-review` — emits `[REDLINE-REVIEW]`, `[CREW-PUSHBACK]`, and `[CREW-SYNC]` wire blocks, updates `.redline.json`, and appends `BLOCK` findings to `.rainmaker-inbox.jsonl`.
- `redline-memory` — unified `$CREW_CONFIG_DIR` 3-Tier Memory inspector (`inspect | pin | edit | forget | reset`) with compartment-wall and anti-poisoning safeguards.
