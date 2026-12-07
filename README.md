# AI Access Monitor

Local folder trust, permission, usage-quota, and CLI version/update dashboard for coding agents on macOS:

- **Claude Code** (`~/.claude.json`, `~/.claude/settings*.json`, `<folder>/.claude/settings*.json`)
- **Grok** (`~/.grok/trusted_folders.toml`, `~/.grok/sessions/`, `~/.grok/config.toml`)
- **Antigravity** (`~/.gemini/antigravity-cli/settings.json`, `~/.gemini/config/`)
- **GPT (Codex)** (`~/.codex/config.toml`, `~/.codex/sessions/`)
- **OpenCode** (`~/.config/opencode/opencode.json[c]`, `<folder>/opencode.json[c]`, `~/.local/share/opencode/opencode.db`)

Every edit backs up the previous file, session directory, or removed database records to `~/.ai-access-backups/` first. The local dashboard listens on `127.0.0.1` only and requires a per-run token.

## Requirements

- macOS 13+ (for the `.app` wrapper)
- Python 3.11+ (`tomllib`, e.g. `brew install python`)
- Xcode Command Line Tools (`swiftc`, `codesign`) to build the macOS wrapper

## Build & Install the macOS App

```bash
# Build at repo root
./macos/build.sh
open "AI Access Monitor.app"

# Or build and install directly to /Applications
./macos/build.sh --install
```

`cc_trust.py` is bundled directly inside `AI Access Monitor.app/Contents/Resources/` so the `.app` is self-contained and works in `/Applications`. After editing `cc_trust.py`, re-run `./macos/build.sh` (or `./macos/build.sh --install`), or set `AI_ACCESS_MONITOR_SCRIPT=/path/to/cc_trust.py` for live development without rebuilding.

## Packaging a Release (DMG & ZIP)

```bash
./macos/package.sh
```

This creates `dist/AI-Access-Monitor-<version>-<arch>.dmg`, `dist/AI-Access-Monitor-<version>-<arch>.zip`, and `dist/SHA256SUMS.txt`.

> **Note for downloaded unsigned builds:** Because the app is ad-hoc signed without an Apple Developer ID certificate, macOS Gatekeeper may warn on first open after downloading from GitHub. Right-click the app → **Open**, or run:
> ```bash
> xattr -dr com.apple.quarantine "/Applications/AI Access Monitor.app"
> ```

## CLI Usage

```bash
/opt/homebrew/bin/python3 cc_trust.py --list
/opt/homebrew/bin/python3 cc_trust.py --usage
/opt/homebrew/bin/python3 cc_trust.py --versions
/opt/homebrew/bin/python3 cc_trust.py --list --tool opencode
/opt/homebrew/bin/python3 cc_trust.py --prune
```
