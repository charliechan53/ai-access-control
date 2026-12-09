# AI Access Monitor

Local folder trust, permission, usage-quota, model-training/telemetry privacy, centralized cross-harness policy sync (with secret-free profile export/import), and harness install/update/uninstall + leftover config cleanup dashboard for coding agents on macOS and Windows:

- **Claude Code** (`~/.claude.json`, `~/.claude/settings*.json`, `<folder>/.claude/settings*.json`)
- **Grok** (`~/.grok/trusted_folders.toml`, `~/.grok/sessions/`, `~/.grok/config.toml`)
- **Antigravity** (`~/.gemini/antigravity-cli/settings.json`, `~/.gemini/config/`)
- **GPT (Codex)** (`~/.codex/config.toml`, `~/.codex/sessions/`)
- **OpenCode** (`~/.config/opencode/opencode.json[c]`, `<folder>/opencode.json[c]`, `~/.local/share/opencode/opencode.db`)
- **VS Code** (`~/.vscode-shared/sharedStorage/state.vscdb` or legacy `Code/User/globalStorage/state.vscdb`, `Code/User/settings.json`, `agent-host-config.json`)
- **Copilot CLI** (`~/.copilot/config.json`, `~/.copilot/settings.json`, `~/.copilot/permissions-config.json`, `~/.copilot/session-state/`)
- **Ollama** (`Ollama/db.sqlite` settings, `working_dir`, network exposure, survey & browser/agent flags, `~/.ollama/models`)
- **oMLX** (`~/.omlx/settings.json`, bind host, CORS, MCP exposure, `claude_code.mode`, model dirs)
- **Gemini CLI** (`~/.gemini/trustedFolders.json`, `~/.gemini/settings.json`)
- **Cursor** (`Cursor/User/globalStorage/state.vscdb`, `Cursor/User/settings.json`, `~/.cursor/mcp.json`)
- **LM Studio** (`~/.lmstudio/settings.json`, `~/.lmstudio/mcp.json`, LAN serving & MCP servers)

Every edit backs up the previous file, session directory, or removed database records to `~/.ai-access-backups/` first. The local dashboard listens on `127.0.0.1` only and requires a per-run token.

## Requirements

- **macOS:** macOS 13+ (for the `.app` wrapper), Python 3.11+ (`tomllib`, e.g. `brew install python`), Xcode Command Line Tools (`swiftc`, `codesign`)
- **Windows:** Windows 10/11 with Microsoft Edge WebView2 Runtime (or download the standalone `.exe` from GitHub Releases; Python 3.11+ + `pyinstaller`, `pywebview`, `pillow` to build from source)

## Build & Install the macOS App

```bash
# Build at repo root
./macos/build.sh
open "AI Access Monitor.app"

# Or build and install directly to /Applications
./macos/build.sh --install
```

`cc_trust.py` is bundled directly inside `AI Access Monitor.app/Contents/Resources/` so the `.app` is self-contained and works in `/Applications`. After editing `cc_trust.py`, re-run `./macos/build.sh` (or `./macos/build.sh --install`), or set `AI_ACCESS_MONITOR_SCRIPT=/path/to/cc_trust.py` for live development without rebuilding.

## Build the Windows App (.exe)

```powershell
python -m pip install pyinstaller pywebview pillow
pwsh -File windows/build.ps1
```

This outputs `dist/AI-Access-Monitor-<version>-win-x64.exe`.

## Packaging a Release (macOS DMG/ZIP & Windows EXE)

```bash
# Local macOS DMG + ZIP
./macos/package.sh
```

Pushing a version tag (`v*`) triggers the GitHub Actions release workflow to build both macOS (`.dmg`, `.zip`) and Windows (`.exe`) artifacts and upload them with `SHA256SUMS.txt` to GitHub Releases.

> **Note for downloaded unsigned builds:** Because the macOS app is ad-hoc signed without an Apple Developer ID certificate, macOS Gatekeeper may warn on first open after downloading from GitHub. Right-click the app → **Open**, or run:
> ```bash
> xattr -dr com.apple.quarantine "/Applications/AI Access Monitor.app"
> ```
> On Windows, SmartScreen may warn on first run for unsigned `.exe` downloads (`More info` → `Run anyway`).

## CLI Usage

```bash
/opt/homebrew/bin/python3 cc_trust.py --list
/opt/homebrew/bin/python3 cc_trust.py --usage
/opt/homebrew/bin/python3 cc_trust.py --versions
/opt/homebrew/bin/python3 cc_trust.py --privacy
/opt/homebrew/bin/python3 cc_trust.py --installs
/opt/homebrew/bin/python3 cc_trust.py --export-profile
/opt/homebrew/bin/python3 cc_trust.py --apply-policy balanced
/opt/homebrew/bin/python3 cc_trust.py --list --tool opencode
/opt/homebrew/bin/python3 cc_trust.py --prune
```
