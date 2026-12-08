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
| `--antigravity-mode=<skills\|agents>` | Configure Antigravity CLI delivery mode. Default is `skills` (1x quota). Aliases: `--antigravity-skills`, `--antigravity-agents`; env: `CREW_ANTIGRAVITY_MODE`. Switching to `skills` moves `agents/` to `agents.disabled/`, strips dangling `"agents"` keys from `plugin.json` and `.cursor-plugin/plugin.json`, and syncs the managed 1x delegation rule in `~/.gemini/GEMINI.md` (fully reversible via `agents`). |
| `--sloptimize`, `--sloptimize=<auto\|enabled\|disabled>`, `--no-sloptimize` | Configure SlopTimize (`st`) integration mode persisted to `${XDG_CONFIG_HOME:-~/.config}/redline/config.json` (`0o600`). Env overrides: `CREW_SLOPTIMIZE_MODE`, `ST_DISABLED=1`, `CREW_SLOPTIMIZE_ENABLED=0`, `$CREW_SLOPTIMIZE_PROMPT`; falls back to `$CREW_CONFIG_DIR/registry.json`. |
| `--graph-nav`, `--graph-nav=<auto\|enabled\|disabled>`, `--no-graph-nav` | Configure CrewGraph (`crew-graph`, `.crew/graph.json`) graph navigation mode persisted to `${XDG_CONFIG_HOME:-~/.config}/redline/config.json` (`0o600`). Solo builds use `--owner redline --respect-owner` and automatically yield writes to `crew-flashmob` when `$CREW_CONFIG_DIR/graph-owner.json` is owned by `crew-flashmob`. Env overrides: `CREW_GRAPH_NAVIGATION_MODE`, `CREW_GRAPH_NAVIGATION_ENABLED=0`, `$CREW_GRAPH_NAVIGATION_PROMPT`; falls back to `$CREW_CONFIG_DIR/registry.json`. |

## Supported Harnesses & Install Paths

All paths honor standard environment overrides (`$HOME`, `$CLAUDE_CONFIG_DIR`, `$CODEX_HOME`, `$CURSOR_CONFIG_DIR`, `$XDG_CONFIG_HOME`, `$CREW_CONFIG_DIR`).

| # | Harness (`--harness` ID) | Install & Configuration Paths | Notes |
| :---: | :--- | :--- | :--- |
| 1 | **Claude Code** (`claude`) | `~/.claude/plugins/marketplaces/redline`<br>`~/.claude/plugins/cache/redline/redline/<ver>`<br>`~/.claude/settings.json`<br>`~/.claude/plugins/known_marketplaces.json`<br>`~/.claude/plugins/installed_plugins.json` | Respects `$CLAUDE_CONFIG_DIR`. Peer-safe JSON merges; automatically prunes superseded cache versions. |
| 2 | **OpenAI Codex** (`codex`) | `~/.codex/plugins/marketplaces/redline`<br>`~/.codex/plugins/cache/redline/redline/<ver>`<br>`~/.codex/config.toml` | Respects `$CODEX_HOME`. Automatically prunes superseded cache versions & stale `plugin-install-*` dirs, and migrates legacy config blocks. |
| 3 | **GitHub Copilot CLI** (`copilot`) | `~/.copilot/installed-plugins/redline` | Syncs plugin bundle including `.github/plugin/plugin.json` and `.github/copilot-instructions.md`. |
| 4 | **Grok CLI** (`grok`) | `~/.grok/installed-plugins/redline-local`<br>`~/.grok/installed-plugins/registry.json`<br>`~/.grok/config.toml` | Peer-safe TOML merge; automatically prunes duplicate Grok install folders and stale registry entries. |
| 5 | **Antigravity CLI** (`antigravity`) | `~/.gemini/config/plugins/redline`<br>`~/.gemini/GEMINI.md` (managed block) | Honors `--antigravity-mode=<skills\|agents>` (default 1x `skills`). |
| 6 | **Gemini CLI** (`gemini`) | `~/.gemini/extensions/redline` | Uses `gemini-extension.json` with `contextFileName: "AGENTS.md"`. |
| 7 | **Pi / Oh My Pi** (`pi`) | `~/.pi/agent/extensions/redline`<br>`~/.omp/extensions/redline` | Syncs `pi-extension/` ESM adapter and bundled skills. |
| 8 | **OpenCode / Kilo Code** (`opencode`) | `${XDG_CONFIG_HOME:-~/.config}/opencode/{redline,plugins/redline.mjs}`<br>`${XDG_CONFIG_HOME:-~/.config}/kilocode/{redline,plugins/redline.mjs}` | Copies the filtered plugin bundle to `redline/` and writes a re-export ESM shim at `plugins/redline.mjs` so relative `../../hooks/` and `../../skills/` imports resolve. |
| 9 | **Cursor** (`cursor`) | `~/.cursor/plugins/redline`<br>`~/.cursor/skills/`<br>`~/.cursor/agents/`<br>`~/.cursor/rules/redline.mdc`<br>`~/.cursor/hooks.json` | Respects `$CURSOR_CONFIG_DIR`. Idempotently merges RedLine hook entries into `hooks.json` without clobbering other hooks. |
| — | **Crew Registry & Local Policy** | `$CREW_CONFIG_DIR/registry/personas/redline.json`<br>`$CREW_CONFIG_DIR/registry/presence.jsonl`<br>`${XDG_CONFIG_HOME:-~/.config}/redline/config.json` (`0o600`) | Defaults `$CREW_CONFIG_DIR` to `~/.config/crew`. Strips `installerTargets` from drop-in `redline.json`, appends `<4096B` LF-only events to `presence.jsonl`, and persists local tooling policy (with `$CREW_CONFIG_DIR/registry.json` fallback). |

## Skill Distribution & Automatic Pruning

- **Plugin-based layout:** RedLine ships all 7 skills (`skills/redline*`, including on-demand `skills/redline-web`) inside each harness's plugin/extension tree (and mirrors them into `~/.cursor/skills/` for Cursor). Standalone per-harness skill mirroring (`--mirror-skills`) is not required for RedLine's plugin-based layout.
- **Automatic cleanup:** Every live sync prunes superseded cache versions under Claude Code and OpenAI Codex (including orphaned `plugin-install-*` temp directories) as well as duplicate Grok plugin folders and stale registry keys, while leaving sibling Crew plugins untouched.

## Installer Safety Guarantees

- **Fail-closed atomic filesystem I/O (`lib/fs-safe.js`):** All config reads and writes reject symlinks (`O_NOFOLLOW` + ancestor checks), enforce bounded reads (1 MiB default), use exclusive `O_CREAT|O_EXCL|O_NOFOLLOW` temp writes with `fsync`, and install directory trees via staged sibling swaps with automatic backup rollback on swap failure.
- **Hardened subprocess execution (`RT-GATE-10`):** Every subprocess runs with `shell: false`, scrubbed child environments (stripping `NODE_OPTIONS`, `LD_*`, `DYLD_*`, `GIT_SSH*`, `BASH_FUNC_*`, etc.), and validated Windows `.cmd`/`.bat` shim containment executed via `process.execPath`.
- **Per-harness error isolation:** Each harness sync runs in isolation; corrupt or non-object JSON/TOML configs fail closed untouched without wiping existing files or blocking healthy harnesses from syncing.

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
# NOTE: Native install keeps agents/ enabled (4x custom-agent billing on Antigravity >= 1.5.17).
# Follow with the installer to switch to default 1x skills mode (agents/ -> agents.disabled/,
# strips dangling "agents" manifest keys, and syncs ~/.gemini/GEMINI.md):
agy plugin install https://github.com/openasocket/RedLine
node scripts/install-all.js --harness antigravity

# Gemini CLI
gemini extensions install https://github.com/openasocket/RedLine

# Pi / Oh My Pi
pi install .

# OpenCode / Kilo Code
# Do NOT copy .opencode/plugins/redline.mjs alone (it resolves ../../hooks/ and ../../skills/).
# Run the installer to copy the filtered bundle to ${XDG_CONFIG_HOME:-~/.config}/opencode/redline/
# and write the re-export shim at ${XDG_CONFIG_HOME:-~/.config}/opencode/plugins/redline.mjs:
node scripts/install-all.js --harness opencode

# Cursor (recommended via installer for rules, skills, agents, and idempotent hooks.json merge)
node scripts/install-all.js --harness cursor
```

## Optional Local Audit, Privacy-Laws & Web-Scanner Tools

RedLine's core scanners and engines require zero npm dependencies, and hooks never auto-install external binaries. To inspect or opt into optional local CLIs (SBOM, license, and headless Chromium web scanning):

```bash
# Check installed vs. missing local tools (sbom, license, optional graph crew-graph, optional scancode-toolkit, optional web playwright)
node scripts/install-tools.js --check --json

# Preview or install standalone crew-graph (https://github.com/openasocket/crew-graph; yields to crew-flashmob when installed)
node scripts/install-tools.js --category graph --dry-run
node scripts/install-tools.js --category graph

# Preview or install optional Playwright for headless Chromium capture in engine/web-scanner.js
# (engine/web-scanner.js also includes a built-in zero-dependency HTTP/HTML fallback)
node scripts/install-tools.js --category web --dry-run
node scripts/install-tools.js --category web
```

### Privacy Laws (`engine/laws-sync.js`), Rules Blob (`engine/web-rules-blob.js`) & Web Scanner (`engine/web-scanner.js`)

- **Offline / Enclave-Safe Law Lookups (`/redline laws status`, `/redline laws query <term>`):**
  ```bash
  node engine/laws-sync.js status --enclave --json
  node engine/laws-sync.js query --domain gdpr --query consent --enclave --json
  # Explicit user-invoked sync (hard-blocked in enclave unless --source-dir <local-mirror> is provided):
  node engine/laws-sync.js sync
  ```
- **Exportable Web-Privacy Rules Blob (TinFoil / Hipster / CI):**
  ```bash
  node engine/web-rules-blob.js --enclave --format summary
  node engine/web-rules-blob.js --out .local/redline-web/web-privacy-rules.json
  ```
- **3-Pass Privacy Web Scanner & TinFoil SARIF v2.1.0 Integration (`/redline web <url>`):**
  - Loopback targets (`localhost`, `127.0.0.1`, `::1`) are allowed by default; non-loopback targets fail closed unless explicit `--authorized` or `--scope-file <path>` is passed. Enclaves and cloud-metadata / link-local SSRF targets are always hard-blocked.
  ```bash
  node engine/web-scanner.js http://localhost:3000
  node engine/web-scanner.js https://your-authorized-site.example --authorized --format sarif --out .local/redline-web/scan.sarif
  ```

## Standby Posture, Activation & Uninstall

- **Standby by default (`hooks/activation.js`):** RedLine emits 0 bytes on `SessionStart` and ordinary prompts until explicitly activated:
  - **One-shot turn:** `/redline <prompt>` (or `/redline <level> <prompt>`) runs RedLine + its guard for that single turn and returns to standby on the next ordinary prompt.
  - **Session status:** Bare `/redline` (or `/redline status`) shows current status and commands.
  - **Current-session enable:** `/redline on` (or `/redline lite|full|paranoid`) enables RedLine **for the current session**; `/redline off` returns to standby.
  - **Whole-Crew relevance-gated enable:** `/crew on` activates lazy domain-matched hydration across installed Crew personas (`/crew off` returns all personas to standby).
  - **Explicit env opt-ins:** `CREW_ACTIVE_PERSONA=redline`, `CREW_SOLO_PERSONA=redline`, `CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, `REDLINE_LEVEL=lite|full|paranoid`, or `REDLINE_AUTO_ACTIVATE=1`.
- **Uninstall:** Remove the harness directories listed in the table above (or use your harness's native `plugin uninstall` / `extensions uninstall` command), remove `"redline@redline"` / `"redline"` from the harness config file if desired, and optionally delete `$CREW_CONFIG_DIR/registry/personas/redline.json` and `${XDG_CONFIG_HOME:-~/.config}/redline/config.json`.
