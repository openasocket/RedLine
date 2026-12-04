# Installing RedLine (`Juris Jules`)

RedLine installs across all **9 supported AI coding harnesses** and registers persona presence with the **Crew Registry** using a single zero-dependency Node.js installer.

## Prerequisites

- **Node.js `>=18`** (uses Node built-ins only; zero npm runtime dependencies).

## Quick Install

From a clone of this repository:

```bash
# Auto-discover and sync all detected harnesses
npm run sync
# Equivalents:
npm run install:all
node scripts/install-all.js
redline-sync # when bin is linked on PATH
```

Preview without writing anything to disk:

```bash
node scripts/install-all.js --dry-run
node scripts/install-all.js --check --json
```

Target one or more specific harnesses without touching others:

```bash
node scripts/install-all.js --harness claude,cursor
node scripts/install-all.js --harness=codex --harness=antigravity
```

## CLI Flags (`scripts/install-all.js`)

| Flag | Behavior |
| :--- | :--- |
| `--dry-run` | Simulate the full sync and print planned actions with zero filesystem writes. |
| `--check` | Read-only audit mode (implies `--dry-run`; writes nothing). |
| `--json` | Emit machine-readable JSON report to stdout. |
| `--help`, `-h` | Print CLI usage and exit `0`. |
| `--pull` | Explicit opt-in to run `git pull --ff-only origin main --tags` before syncing (guarded to a clean `main` branch with an `origin` remote). Default is **OFF**. |
| `--no-pull` | Explicit opt-out alias (no-op when `--pull` is not set). |
| `--harness <id[,id...]>`, `--harness=<id[,id...]>` | Restrict installation to specific harness ID(s). Alias: `--harnesses`. Repeatable or comma-separated; fails closed on invalid IDs. Valid IDs: `claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`. |
| `--antigravity-mode=<skills\|agents>` | Configure Antigravity CLI delivery mode. Default is `skills` (1x quota). Aliases: `--antigravity-skills`, `--antigravity-agents`; env: `CREW_ANTIGRAVITY_MODE`. Switching to `skills` cleanly removes dangling `"agents"` manifest entries when `agents/` is disabled and restores them when switching back to `agents`. |
| `--sloptimize`, `--sloptimize=<auto\|enabled\|disabled>`, `--no-sloptimize` | Configure SlopTimize (`st`) integration mode persisted to `~/.config/redline/config.json`. Env: `CREW_SLOPTIMIZE_MODE`, `ST_DISABLED=1`. |
| `--graph-nav`, `--graph-nav=<auto\|enabled\|disabled>`, `--no-graph-nav` | Configure RustyGraphify graph navigation mode persisted to `~/.config/redline/config.json`. Env: `CREW_GRAPH_NAVIGATION_MODE`. |

## Supported Harnesses & Install Paths

All paths honor standard environment overrides (`$HOME`, `$CLAUDE_CONFIG_DIR`, `$CODEX_HOME`, `$CURSOR_CONFIG_DIR`, `$XDG_CONFIG_HOME`, `$CREW_CONFIG_DIR`).

| # | Harness (`--harness` ID) | Install & Configuration Paths | Notes |
| :---: | :--- | :--- | :--- |
| 1 | **Claude Code** (`claude`) | `~/.claude/plugins/marketplaces/redline`<br>`~/.claude/plugins/cache/redline/redline/<ver>`<br>`~/.claude/settings.json`<br>`~/.claude/plugins/known_marketplaces.json`<br>`~/.claude/plugins/installed_plugins.json` | Respects `$CLAUDE_CONFIG_DIR`. Peer-safe JSON merges; automatically prunes superseded cache versions. |
| 2 | **OpenAI Codex** (`codex`) | `~/.codex/plugins/marketplaces/redline`<br>`~/.codex/plugins/cache/redline/redline/<ver>`<br>`~/.codex/config.toml` | Respects `$CODEX_HOME`. Automatically prunes superseded cache versions & stale `plugin-install-*` dirs, and migrates legacy config blocks. |
| 3 | **GitHub Copilot CLI** (`copilot`) | `~/.copilot/installed-plugins/redline` | Syncs plugin bundle including `.github/plugin/plugin.json` and `.github/copilot-instructions.md`. |
| 4 | **Grok CLI** (`grok`) | `~/.grok/installed-plugins/redline-local`<br>`~/.grok/installed-plugins/registry.json`<br>`~/.grok/config.toml` | Peer-safe TOML merge; automatically prunes duplicate Grok install folders and stale registry entries. |
| 5 | **Antigravity CLI** (`antigravity`) | `~/.gemini/config/plugins/redline`<br>`~/.gemini/GEMINI.md` (managed block) | Honors `--antigravity-mode=<skills\|agents>` (default `skills`). |
| 6 | **Gemini CLI** (`gemini`) | `~/.gemini/extensions/redline` | Uses `gemini-extension.json` with `contextFileName: "AGENTS.md"`. |
| 7 | **Pi / Oh My Pi** (`pi`) | `~/.pi/agent/extensions/redline`<br>`~/.omp/extensions/redline` | Syncs `pi-extension/` ESM adapter and bundled skills. |
| 8 | **OpenCode / Kilo Code** (`opencode`) | `$XDG_CONFIG_HOME/opencode/{redline,plugins/redline.mjs}`<br>`$XDG_CONFIG_HOME/kilocode/{redline,plugins/redline.mjs}` | Defaults `$XDG_CONFIG_HOME` to `~/.config`; writes ESM entrypoint shim. |
| 9 | **Cursor** (`cursor`) | `~/.cursor/plugins/redline`<br>`~/.cursor/skills/`<br>`~/.cursor/agents/`<br>`~/.cursor/rules/redline.mdc`<br>`~/.cursor/hooks.json` | Respects `$CURSOR_CONFIG_DIR`. Idempotently merges RedLine hook entries into `hooks.json` without clobbering other hooks. |
| — | **Crew Registry & Local Policy** | `$CREW_CONFIG_DIR/registry/personas/redline.json`<br>`$CREW_CONFIG_DIR/registry/presence.jsonl`<br>`~/.config/redline/config.json` | Defaults `$CREW_CONFIG_DIR` to `~/.config/crew`. Strips `installerTargets` from drop-in `redline.json`, appends `<4096B` LF-only events to `presence.jsonl`, and persists local tooling policy. |

## Skill Distribution & Automatic Pruning

- **Plugin-based layout:** RedLine ships all 6 skills (`skills/redline*`) inside each harness's plugin/extension tree (and mirrors them into `~/.cursor/skills/` for Cursor). Standalone per-harness skill mirroring (`--mirror-skills`) is not required for RedLine's plugin-based layout.
- **Automatic cleanup:** Every live sync prunes superseded cache versions under Claude Code and OpenAI Codex (including orphaned `plugin-install-*` temp directories) as well as duplicate Grok plugin folders and stale registry keys, while leaving sibling Crew plugins untouched.

## Native Per-Harness Install Commands

If you prefer a harness's built-in plugin manager instead of `scripts/install-all.js`:

```bash
# Claude Code
claude plugin marketplace add openasocket/RedLine && claude plugin install redline@redline

# OpenAI Codex
codex plugin marketplace add openasocket/RedLine && codex plugin add redline@redline

# GitHub Copilot CLI
copilot plugin marketplace add openasocket/RedLine && copilot plugin install redline@redline

# Grok CLI
grok plugin install openasocket/RedLine --trust

# Antigravity CLI
agy plugin install https://github.com/openasocket/RedLine

# Gemini CLI
gemini extensions install https://github.com/openasocket/RedLine

# Pi / Oh My Pi
pi install .

# OpenCode / Kilo Code
cp .opencode/plugins/redline.mjs "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/plugins/redline.mjs"

# Cursor (recommended via installer for rules, skills, agents, and idempotent hooks.json merge)
node scripts/install-all.js --harness cursor
```

## Standby Posture & Uninstall

- **Standby by default:** RedLine stays quiet until explicitly invoked via `/redline` (or `/jules`), enabled for a project with `/redline on`, or activated alongside other Crew personas with `/crew on`. Use `/redline off` to return to standby at any time.
- **Uninstall:** Remove the harness directories listed in the table above (or use your harness's native `plugin uninstall` / `extensions uninstall` command), remove `"redline@redline"` / `"redline"` from the harness config file if desired, and optionally delete `$CREW_CONFIG_DIR/registry/personas/redline.json` and `~/.config/redline/config.json`.
