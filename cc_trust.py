#!/usr/bin/env python3
"""
cc_trust.py - folder trust & permission monitor for the local coding agents.

  python3 cc_trust.py            # open the dashboard in your browser
  python3 cc_trust.py --list     # print a summary in the terminal
  python3 cc_trust.py --prune    # forget folders that no longer exist (asks first)

Tools and the files they trust from:
  Claude Code     ~/.claude.json projects, plus ~/.claude/settings*.json
                  and <folder>/.claude/settings*.json (also at the git root)
  Grok            ~/.grok/trusted_folders.toml, session folders under
                  ~/.grok/sessions, and permission rules in config / permission toml
  Antigravity     ~/.gemini/antigravity-cli/settings.json (trustedWorkspaces,
                  permissions), plus ~/.gemini/config/config.json and projects
  GPT (Codex)     ~/.codex/config.toml  [projects."<path>"].trust_level
                  (the same file ChatGPT.app writes)
  OpenCode        ~/.config/opencode/opencode.json[c], <folder>/opencode.json[c],
                  and ~/.local/share/opencode/opencode.db (projects & sessions)
  VS Code         ~/.vscode-shared/sharedStorage/state.vscdb (or legacy
                  Code/User/globalStorage/state.vscdb), Code/User/settings.json,
                  and agent-host-config.json
  Copilot CLI     ~/.copilot/config.json (trustedFolders), ~/.copilot/settings.json,
                  ~/.copilot/permissions-config.json, and ~/.copilot/session-state

Also supports live/cached usage & quota monitoring (--usage / /api/usage),
harness version checking & updates (--versions / /api/versions), and
model-training & telemetry privacy checks (--privacy).

Every write copies the old file into ~/.ai-access-backups/ first.
The server listens on 127.0.0.1 only and needs a per-run token.
Python stdlib only.
"""
import argparse, json, os, platform, plistlib, re, secrets, shutil, sqlite3, subprocess, sys, tempfile, threading, time, webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
try:
    import tomllib
except ModuleNotFoundError:
    sys.stderr.write(
        "cc_trust.py needs Python 3.11 or newer (the tomllib module).\n"
        "macOS /usr/bin/python3 is too old. Run it with Homebrew Python:\n"
        "  /opt/homebrew/bin/python3 cc_trust.py\n"
    )
    raise SystemExit(1)
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse, parse_qs
import urllib.error, urllib.request

CLAUDE_KINDS = ("allow", "ask", "deny", "additionalDirectories")
ANTIGRAVITY_KINDS = ("allow", "ask", "deny")
OPENCODE_KINDS = ("allow", "ask", "deny")
VSCODE_KINDS = ("allow", "ask", "deny")
COPILOT_KINDS = ("allowedUrls", "deniedUrls")
GEMINI_KINDS = ("allow", "deny")
LMSTUDIO_KINDS = ("mcpServers",)
TOOL_IDS = (
    "claude",
    "grok",
    "antigravity",
    "codex",
    "opencode",
    "vscode",
    "copilot",
    "ollama",
    "omlx",
    "gemini",
    "cursor",
    "lmstudio",
)
APPS = {
    "claude": "Claude",
    "grok": "Grok Bot",
    "antigravity": "Antigravity",
    "codex": "ChatGPT",
    "opencode": "OpenCode",
    "vscode": "Visual Studio Code",
    "ollama": "Ollama",
    "omlx": "oMLX",
    "cursor": "Cursor",
    "lmstudio": "LM Studio",
}


def _win_app_exe(tool_id: str) -> str | None:
    if sys.platform != "win32":
        return None
    rel_map = {
        "vscode": [
            ("Programs", "Microsoft VS Code", "Code.exe"),
            ("Microsoft VS Code", "Code.exe"),
        ],
        "ollama": [
            ("Programs", "Ollama", "ollama app.exe"),
            ("Programs", "Ollama", "ollama.exe"),
        ],
        "cursor": [
            ("Programs", "cursor", "Cursor.exe"),
            ("Cursor", "Cursor.exe"),
        ],
        "lmstudio": [
            ("Programs", "LM Studio", "LM Studio.exe"),
        ],
    }
    rels = rel_map.get(tool_id)
    if not rels:
        return None
    for base in (os.environ.get("LOCALAPPDATA"), os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
        if not base:
            continue
        for rel in rels:
            exe = Path(base).joinpath(*rel)
            if exe.is_file():
                return str(exe)
    return None
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
HEADER_RE = re.compile(
    r'^\[(folders|projects)\.(?:"((?:\\.|[^"\\])*)"|\'([^\'\\]*)\')\]\s*$'
)
_SUBPROC_KW = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}


def _cmd_args(args: list[str]) -> list[str]:
    if sys.platform == "win32" and args and str(args[0]).lower().endswith((".cmd", ".bat")):
        return ["cmd.exe", "/c", *args]
    return args


def _sqlite_ro(path: Path, timeout: float = 2.0):
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=timeout)


# ---------- small helpers ----------
def toml_basic(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def toml_unbasic(s: str) -> str:
    out = []
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            n = s[i + 1]
            out.append({"\\": "\\", '"': '"', "n": "\n", "t": "\t", "r": "\r"}.get(n, n))
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def parse_header(line: str):
    m = HEADER_RE.match(line.strip())
    if not m:
        return None
    key = m.group(2) if m.group(2) is not None else m.group(3)
    if m.group(2) is not None:
        key = toml_unbasic(key)
    return m.group(1), key


def newline_of(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def table_spans(lines, section: str):
    """Yield (start, end, key) for [section."key"] tables. end is exclusive."""
    starts = []
    for i, line in enumerate(lines):
        parsed = parse_header(line.rstrip("\r\n"))
        if parsed and parsed[0] == section:
            starts.append((i, parsed[1]))
    for n, (start, key) in enumerate(starts):
        end = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        # stop early at any other toml table so we don't swallow [notice]
        for j in range(start + 1, end):
            if lines[j].lstrip().startswith("["):
                end = j
                break
        yield start, end, key


def join_lines(lines) -> str:
    text = "".join(lines)
    if text and not text.endswith(("\n", "\r\n")):
        text += "\n"
    return text


def upsert_toml_table(text: str, section: str, key: str, body_lines: list[str]) -> str:
    """Replace the body of [section."key"], or append the table. body_lines have no newlines."""
    nl = newline_of(text or "")
    lines = text.splitlines(keepends=True) if text else []
    new_body = [b + nl for b in body_lines]
    for start, end, found in table_spans(lines, section):
        if found == key:
            lines[start + 1:end] = new_body
            return join_lines(lines)
    block = [f"[{section}.{toml_basic(key)}]{nl}", *new_body]
    if lines and lines[-1].strip() != "":
        lines.append(nl)
    if lines and lines[-1].strip() != "":
        lines.append(nl)
    lines.extend(block)
    return join_lines(lines)


def _set_toml_section_key(text: str, section: str, key: str, value_literal: str) -> str:
    """Set `key = value_literal` inside `[section]` (or append `[section]`), preserving comments."""
    nl = newline_of(text or "\n")
    lines = text.splitlines(keepends=True) if text else []
    target_hdr = f"[{section}]"
    key_re = re.compile(rf"^(\s*){re.escape(key)}\s*=")
    for i, line in enumerate(lines):
        if line.strip() != target_hdr:
            continue
        end = len(lines)
        for j in range(i + 1, len(lines)):
            if lines[j].lstrip().startswith("["):
                end = j
                break
        for k in range(i + 1, end):
            raw = lines[k].strip()
            if not raw or raw.startswith("#"):
                continue
            m = key_re.match(lines[k])
            if m:
                lines[k] = f"{m.group(1)}{key} = {value_literal}{nl}"
                res = join_lines(lines)
                tomllib.loads(res)
                return res
        lines.insert(i + 1, f"{key} = {value_literal}{nl}")
        res = join_lines(lines)
        tomllib.loads(res)
        return res
    if lines and lines[-1].strip() != "":
        lines.append(nl)
    lines.extend([f"{target_hdr}{nl}", f"{key} = {value_literal}{nl}"])
    res = join_lines(lines)
    tomllib.loads(res)
    return res


def _set_toml_top_key(text: str, key: str, value_literal: str) -> str:
    """Set top-level `key = value_literal` before the first [table] header."""
    nl = newline_of(text or "\n")
    lines = text.splitlines(keepends=True) if text else []
    first_tbl = len(lines)
    for i, line in enumerate(lines):
        if line.lstrip().startswith("["):
            first_tbl = i
            break
    key_re = re.compile(rf"^(\s*){re.escape(key)}\s*=")
    for i in range(first_tbl):
        raw = lines[i].strip()
        if not raw or raw.startswith("#"):
            continue
        m = key_re.match(lines[i])
        if m:
            lines[i] = f"{m.group(1)}{key} = {value_literal}{nl}"
            res = join_lines(lines)
            tomllib.loads(res)
            return res
    lines.insert(first_tbl, f"{key} = {value_literal}{nl}")
    res = join_lines(lines)
    tomllib.loads(res)
    return res


def body_assignments(body_lines):
    """Non-comment assignment keys in a table body."""
    keys = []
    for line in body_lines:
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        name = raw.split("=", 1)[0].strip()
        if name:
            keys.append(name)
    return keys


def _drop_table_text(text: str, section: str, key: str, drop_keys: set[str]):
    """Remove [section."key"] when every assignment is in drop_keys.

    If the table has other keys, only the drop_keys lines are removed.
    Returns None when that table is not in the file.
    """
    lines = text.splitlines(keepends=True)
    nl = newline_of(text or "\n")
    for start, end, found in table_spans(lines, section):
        if found != key:
            continue
        body = lines[start + 1:end]
        keys = body_assignments(body)
        if not keys or set(keys) <= drop_keys:
            del lines[start:end]
        else:
            kept = [ln for ln in body if ln.split("=", 1)[0].strip() not in drop_keys]
            lines[start + 1:end] = kept or [nl]
        return join_lines(lines)
    return None


def remove_toml_string(text: str, key: str, value: str) -> str:
    """Remove one string from a `key = [..]` array. Supports one line or a [ ] block."""
    lines = text.splitlines(keepends=True)
    assign = re.compile(rf'^(\s*){re.escape(key)}(\s*=\s*)(.*)$')
    for i, line in enumerate(lines):
        raw = line.rstrip("\r\n")
        m = assign.match(raw)
        if not m:
            continue
        nl = "\r\n" if line.endswith("\r\n") else "\n"
        indent, eq, rhs = m.group(1), m.group(2), m.group(3).strip()
        if rhs.startswith("[") and rhs.endswith("]"):
            items = tomllib.loads("v = " + rhs)["v"]
            if not isinstance(items, list) or value not in items:
                raise KeyError(value)
            items.remove(value)
            rendered = "[" + ", ".join(toml_basic(str(x)) for x in items) + "]"
            lines[i] = f"{indent}{key}{eq}{rendered}{nl}"
            return join_lines(lines)
        if rhs == "[":
            end = None
            for j in range(i + 1, len(lines)):
                if lines[j].strip() == "]":
                    end = j
                    break
            if end is None:
                raise ValueError(f"{key} array is not closed")
            parsed = tomllib.loads("v = [\n" + "".join(lines[i + 1:end]) + "]")["v"]
            if value not in parsed:
                raise KeyError(value)
            parsed.remove(value)
            rendered = "[" + ", ".join(toml_basic(str(x)) for x in parsed) + "]"
            lines[i:end + 1] = [f"{indent}{key}{eq}{rendered}{nl}"]
            return join_lines(lines)
        raise ValueError(f"{key} is not a string array")
    raise KeyError(key)


def proc_running(basenames: tuple[str, ...], arg_markers: tuple[str, ...] = ()) -> bool:
    try:
        if sys.platform == "win32":
            out = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                **_SUBPROC_KW,
            )
            if out.returncode == 0:
                targets = {b.lower() for b in basenames} | {f"{b.lower()}.exe" for b in basenames}
                for line in out.stdout.splitlines():
                    if not line.strip().startswith('"'):
                        continue
                    img = line.split('"', 2)[1].strip().lower()
                    if img in targets:
                        return True
            return False
        out = subprocess.run(["ps", "-ax", "-o", "comm="], capture_output=True, text=True)
        if out.returncode == 0:
            for line in out.stdout.splitlines():
                base = line.strip().rsplit("/", 1)[-1]
                if base in basenames:
                    return True
        if arg_markers:
            args = subprocess.run(["ps", "-ax", "-o", "args="], capture_output=True, text=True)
            if args.returncode == 0:
                for line in args.stdout.splitlines():
                    if any(mark in line for mark in arg_markers):
                        return True
    except (OSError, FileNotFoundError):
        return False
    return False


def is_wide(path: str, home: Path) -> bool:
    try:
        p = Path(path)
    except (TypeError, ValueError):
        return False
    if not p.is_absolute():
        return False
    if p == Path("/") or p.parent == p or p == home:
        return True
    if sys.platform == "win32" and str(p).lower() == str(home).lower():
        return True
    try:
        if home.is_relative_to(p):
            return True
    except (ValueError, OSError):
        pass
    sensitive = {home / name for name in ("Downloads", "Desktop", "Documents", "Library")}
    if sys.platform == "darwin":
        sensitive.add(home / "Library" / "Preferences")
    if sys.platform == "win32":
        pl = str(p).lower()
        return pl in {str(s).lower() for s in sensitive}
    return p in sensitive


def git_root(p: Path):
    for d in (p, *p.parents):
        if (d / ".git").exists():
            return d
    return None


class Backups:
    def __init__(self, root: Path):
        self.root = root

    def write_text(self, path: Path, text: str, mode: int | None = None):
        self.root.mkdir(parents=True, exist_ok=True)
        if path.exists():
            tag = re.sub(r'[\\/:*?"<>|]+', "_", str(path)).strip("_")
            stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 10**6:06d}"
            shutil.copy2(path, self.root / f"{tag}.{stamp}")
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        if sys.platform != "win32":
            if path.exists():
                try:
                    os.chmod(tmp, path.stat().st_mode & 0o777)
                except OSError:
                    pass
            elif mode is not None:
                os.chmod(tmp, mode)
        os.replace(tmp, path)

    def write_json(self, path: Path, data, mode: int | None = None):
        self.write_text(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n", mode)

    def archive_dir(self, path: Path):
        self.root.mkdir(parents=True, exist_ok=True)
        tag = re.sub(r'[\\/:*?"<>|]+', "_", str(path)).strip("_")
        stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 10**6:06d}"
        dest = self.root / f"{tag}.{stamp}"
        shutil.move(str(path), str(dest))
        return dest


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except FileNotFoundError:
        return None, None
    except (json.JSONDecodeError, OSError) as e:
        return None, str(e)


def load_toml(path: Path):
    try:
        return tomllib.loads(path.read_text(encoding="utf-8")), None
    except FileNotFoundError:
        return None, None
    except (tomllib.TOMLDecodeError, OSError) as e:
        return None, str(e)


def load_jsonc(path: Path):
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None, None
    except OSError as e:
        return None, str(e)
    out = []
    i = 0
    n = len(raw)
    in_str = False
    esc = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] not in "\r\n":
                i += 1
        elif ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    cleaned = re.sub(r",(\s*[}\]])", r"\1", "".join(out))
    try:
        return json.loads(cleaned), None
    except json.JSONDecodeError as e:
        return None, str(e)


def rule_list(value):
    if not isinstance(value, list):
        return []
    return [x for x in value if isinstance(x, str)]


def file_entry(path: Path, scope: str, rules: dict, error, editable_kinds: set[str]):
    packed = {}
    for kind, items in rules.items():
        packed[kind] = [{"text": item, "editable": kind in editable_kinds} for item in items]
    return {"file": str(path), "scope": scope, "rules": packed, "error": error}


def _find_cli(name: str, home: Path):
    found = shutil.which(name)
    if found:
        return found
    if sys.platform == "win32":
        dirs = [
            home / ".local" / "bin",
            home / ".opencode" / "bin",
            home / ".lmstudio" / "bin",
            home / ".cache" / "lm-studio" / "bin",
        ]
        if os.environ.get("APPDATA"):
            dirs.append(Path(os.environ["APPDATA"]) / "npm")
        if os.environ.get("LOCALAPPDATA"):
            dirs.append(Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Microsoft VS Code" / "bin")
            dirs.append(Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Ollama")
            dirs.append(Path(os.environ["LOCALAPPDATA"]) / "Microsoft" / "WinGet" / "Links")
        for d in dirs:
            for ext in (".exe", ".cmd", ".bat"):
                cand = d / f"{name}{ext}"
                if cand.is_file():
                    return str(cand)
        return None
    for cand in (
        home / ".local" / "bin" / name,
        home / ".opencode" / "bin" / name,
        home / ".omlx" / "bin" / name,
        home / ".lmstudio" / "bin" / name,
        home / ".cache" / "lm-studio" / "bin" / name,
        Path("/opt/homebrew/bin") / name,
        Path("/usr/local/bin") / name,
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _fmt_local_dt(dt: datetime, with_year: bool = False) -> str:
    local = dt.astimezone()
    return local.strftime("%Y-%m-%d %H:%M" if with_year else "%b %d %H:%M")


def _fmt_epoch(ts: float | int | None, with_year: bool = False):
    if ts is None:
        return None
    try:
        return _fmt_local_dt(datetime.fromtimestamp(float(ts), tz=timezone.utc), with_year=with_year)
    except (ValueError, OSError, OverflowError):
        return None


def _fmt_iso(raw: str | None, with_year: bool = False):
    if not raw or not isinstance(raw, str):
        return None, None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp(), _fmt_local_dt(dt, with_year=with_year)
    except ValueError:
        return None, raw


def _fmt_tokens(n) -> str:
    try:
        val = float(n or 0)
    except (TypeError, ValueError):
        return "0"
    if val >= 1_000_000:
        return f"{val / 1_000_000:.2f}M"
    if val >= 1_000:
        return f"{val / 1_000:.1f}K"
    return str(int(val))


def _window_label(minutes) -> str:
    if minutes == 300:
        return "5-hour"
    if minutes == 10080:
        return "7-day"
    try:
        m = int(minutes)
        if m % 1440 == 0:
            return f"{m // 1440}-day"
        if m % 60 == 0:
            return f"{m // 60}-hour"
        return f"{m}m"
    except (TypeError, ValueError):
        return "Window"


def _limit_item(label: str, used_pct: float | None, resets_at: str | None, reset: bool = False):
    rem = None if used_pct is None else max(0.0, min(100.0, round(100.0 - used_pct, 1)))
    used = None if used_pct is None else max(0.0, min(100.0, round(used_pct, 1)))
    return {
        "label": label,
        "usedPct": used,
        "remainingPct": rem,
        "resetsAt": resets_at,
        "reset": bool(reset),
    }


def _usage_pack(tool, status: str, source: str, plan=None, updated_at=None, note=None, limits=None, stats=None):
    return {
        "id": tool.id,
        "name": tool.name,
        "status": status,
        "source": source,
        "plan": plan,
        "updatedAt": updated_at,
        "note": note,
        "limits": limits or [],
        "stats": stats or [],
    }


SEMVER_RE = re.compile(r"(\d+(?:\.\d+)+)")


def _parse_semver(text: str | None):
    if not text or not isinstance(text, str):
        return None, ()
    m = SEMVER_RE.search(text)
    if not m:
        return None, ()
    ver = m.group(1)
    return ver, tuple(int(x) for x in ver.split("."))


def _version_lt(cur: str | None, latest: str | None) -> bool:
    _, a = _parse_semver(cur)
    _, b = _parse_semver(latest)
    if not a or not b:
        return False
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) < b + (0,) * (n - len(b))


def _fetch_npm_latest(pkg: str, timeout: float = 5.0):
    url = f"https://registry.npmjs.org/{pkg}/latest"
    req = urllib.request.Request(url, headers={"User-Agent": "ai-access-monitor"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        ver, _ = _parse_semver(data.get("version") if isinstance(data, dict) else None)
        if ver:
            return ver, None
        return None, "missing version field"
    except (urllib.error.URLError, json.JSONDecodeError, OSError, TimeoutError) as e:
        return None, str(e)


def _fetch_github_latest(repo: str, timeout: float = 4.0):
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(url, headers={"User-Agent": "ai-access-monitor"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        raw = data.get("tag_name") if isinstance(data, dict) else None
        ver, _ = _parse_semver(raw)
        if ver:
            return ver, None
        return None, "missing tag_name"
    except (urllib.error.URLError, json.JSONDecodeError, OSError, TimeoutError) as e:
        return None, str(e)


def _mac_app_version(app_name: str, home: Path):
    for base in (Path("/Applications"), home / "Applications"):
        plist = base / f"{app_name}.app" / "Contents" / "Info.plist"
        if plist.is_file():
            try:
                info = plistlib.loads(plist.read_bytes())
                ver, _ = _parse_semver(info.get("CFBundleShortVersionString"))
                return ver, None
            except (OSError, Exception) as e:
                return None, str(e)
    return None, None


def _fetch_vscode_latest(timeout: float = 4.0):
    mach = platform.machine().lower()
    if sys.platform == "win32":
        arch = "win32-arm64-user" if "arm" in mach else "win32-x64-user"
    elif sys.platform == "darwin":
        arch = "darwin-arm64" if "arm" in mach else "darwin"
    else:
        arch = "linux-x64"
    url = f"https://update.code.visualstudio.com/api/update/{arch}/stable/latest"
    req = urllib.request.Request(url, headers={"User-Agent": "ai-access-monitor"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        raw = (data.get("name") or data.get("productVersion")) if isinstance(data, dict) else None
        ver, _ = _parse_semver(raw)
        if ver:
            return ver, None
        return None, "missing version field"
    except (urllib.error.URLError, json.JSONDecodeError, OSError, TimeoutError) as e:
        return None, str(e)


def _fetch_github_latest(repo: str, timeout: float = 4.0):
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(url, headers={"User-Agent": "ai-access-monitor"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        raw = data.get("tag_name") if isinstance(data, dict) else None
        ver, _ = _parse_semver(raw)
        if ver:
            return ver, None
        return None, "missing tag_name"
    except (urllib.error.URLError, json.JSONDecodeError, OSError, TimeoutError) as e:
        return None, str(e)


def _mac_app_version(app_name: str, home: Path):
    for base in (Path("/Applications"), home / "Applications"):
        plist = base / f"{app_name}.app" / "Contents" / "Info.plist"
        if plist.is_file():
            try:
                info = plistlib.loads(plist.read_bytes())
                ver, _ = _parse_semver(info.get("CFBundleShortVersionString"))
                return ver, None
            except (OSError, Exception) as e:
                return None, str(e)
    return None, None


def _run_cli_version(cli: str, timeout: float = 5.0):
    try:
        proc = subprocess.run(_cmd_args([cli, "--version"]), capture_output=True, text=True, timeout=timeout, **_SUBPROC_KW)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)
    raw = ANSI_RE.sub("", (proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    ver, _ = _parse_semver(raw)
    if ver:
        return ver, None
    return None, raw or f"exit {proc.returncode}"


def _version_pack(tool, installed, latest, update_available: bool, source: str, can_update: bool = True, note=None, update_cmd=None):
    return {
        "id": tool.id,
        "name": tool.name,
        "installed": installed,
        "latest": latest,
        "updateAvailable": bool(update_available),
        "canUpdate": bool(can_update),
        "source": source,
        "note": note,
        "updateCmd": update_cmd,
    }


def _privacy_pack(tool, status: str, label: str, training: str, telemetry: str | None = None,
                  portal_url: str | None = None, portal_label: str | None = None, details=None,
                  can_disable_telemetry: bool = False, disable_hint: str | None = None):
    return {
        "id": tool.id,
        "name": tool.name,
        "status": status,
        "label": label,
        "training": training,
        "telemetry": telemetry,
        "portalUrl": portal_url,
        "portalLabel": portal_label,
        "details": details or [],
        "canDisableTelemetry": bool(can_disable_telemetry),
        "disableHint": disable_hint,
    }


def _env_truthy(val) -> bool:
    return str(val or "").strip().lower() in ("1", "true", "yes", "on")


def _settings_pack(mode_summary: str, sandbox_summary: str, editable: bool = True, controls=None,
                   add_rule_kinds=None, rule_placeholder: str = ""):
    return {
        "modeSummary": mode_summary,
        "sandboxSummary": sandbox_summary,
        "editable": bool(editable),
        "controls": controls or [],
        "addRuleKinds": list(add_rule_kinds or []),
        "rulePlaceholder": rule_placeholder,
    }


def _run_update_cmd(tool, cmd: list[str], timeout: int = 180):
    before = tool.version_info().get("installed")
    try:
        proc = subprocess.run(_cmd_args(cmd), capture_output=True, text=True, timeout=timeout, **_SUBPROC_KW)
        raw = ANSI_RE.sub("", (proc.stdout or "") + "\n" + (proc.stderr or ""))
        lines = [ln.strip() for ln in re.split(r"[\r\n]+", raw) if ln.strip()]
        output = "\n".join(lines[-6:]) if lines else f"exit {proc.returncode}"
        ok = proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired) as e:
        output = str(e)
        ok = False
    after_info = tool.version_info()
    return {
        "tool": tool.id,
        "ok": ok,
        "before": before,
        "after": after_info.get("installed"),
        "version": after_info,
        "output": output,
    }


def _detect_pkg_managers(home: Path) -> dict[str, str | None]:
    return {
        "npm": _find_cli("npm", home),
        "brew": _find_cli("brew", home) if sys.platform != "win32" else None,
        "winget": _find_cli("winget", home) if sys.platform == "win32" else None,
    }


def _detect_install_method(
    cli_path: str | None,
    home: Path,
    npm_pkg: str | None = None,
    brew_cask: str | None = None,
    brew_formula: str | None = None,
    winget_id: str | None = None,
) -> tuple[str, str | None, str | None]:
    if not cli_path:
        return "none", None, None
    p = Path(cli_path)
    try:
        resolved = str(p.resolve())
    except OSError:
        resolved = str(p)
    lp = str(p).replace("\\", "/").lower()
    lr = resolved.replace("\\", "/").lower()
    if "/caskroom/" in lr:
        after = resolved.replace("\\", "/").split("/Caskroom/", 1)[-1]
        if after == resolved.replace("\\", "/"):
            after = lr.split("/caskroom/", 1)[-1]
        cask = after.split("/", 1)[0] or brew_cask
        return "brew-cask", resolved, cask
    if "/cellar/" in lr:
        after = resolved.replace("\\", "/").split("/Cellar/", 1)[-1]
        if after == resolved.replace("\\", "/"):
            after = lr.split("/cellar/", 1)[-1]
        formula = after.split("/", 1)[0] or brew_formula
        return "brew", resolved, formula
    if (
        "/node_modules/" in lr
        or "/appdata/roaming/npm/" in lp
        or "/npm/" in lp
        or (
            sys.platform == "win32"
            and lp.endswith((".cmd", ".ps1"))
            and npm_pkg
            and (p.parent / "node_modules" / Path(*npm_pkg.split("/"))).exists()
        )
    ):
        return "npm", resolved, npm_pkg
    if sys.platform == "win32" and ("/microsoft/winget/links/" in lp or "/microsoft/winget/packages/" in lr):
        return "winget", resolved, winget_id
    if "/applications/" in lr or ".app/" in lr or "/microsoft vs code/" in lr:
        return "app", resolved, None
    try:
        home_res = home.resolve()
        for cand in (p, Path(resolved)):
            cand_norm = cand.parent.resolve() / cand.name if cand.is_symlink() else cand.resolve()
            if cand_norm.is_relative_to(home_res):
                return "native", resolved, None
    except OSError:
        pass
    return "other", resolved, None


_CONFIG_EXTS = {".json", ".jsonc", ".toml", ".db", ".sqlite", ".yaml", ".yml", ".jsonl"}
_PROTECTED_DIR_NAMES = {"sessions", "projects", "session-state", "backups"}


def _is_safe_native_binary_path(path: Path, home: Path, allowed_rel_roots: tuple[tuple[str, ...], ...]) -> bool:
    try:
        home_res = home.resolve()
        parent_res = path.parent.resolve()
        cand_norm = parent_res / path.name
    except OSError:
        return False
    if cand_norm.suffix.lower() in _CONFIG_EXTS or cand_norm.name.lower() in _PROTECTED_DIR_NAMES:
        return False
    for rel in allowed_rel_roots:
        root = home_res.joinpath(*rel)
        if cand_norm != root and cand_norm.is_relative_to(root):
            return True
    return False


def _remove_native_paths(
    paths: list[Path],
    home: Path,
    allowed_rel_roots: tuple[tuple[str, ...], ...],
) -> tuple[list[str], list[str]]:
    validated: list[Path] = []
    for p in paths:
        if not _is_safe_native_binary_path(p, home, allowed_rel_roots):
            raise PermissionError(f"Refusing to delete path outside allowed binary directories: {p}")
        validated.append(p)
    removed: list[str] = []
    skipped: list[str] = []
    for p in validated:
        if not (p.exists() or p.is_symlink()):
            skipped.append(str(p))
            continue
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        else:
            p.unlink()
        removed.append(str(p))
    return removed, skipped


def _run_pkg_cmd(cmd: list[str], timeout: int = 240) -> tuple[bool, str]:
    try:
        proc = subprocess.run(_cmd_args(cmd), capture_output=True, text=True, timeout=timeout, **_SUBPROC_KW)
        raw = ANSI_RE.sub("", (proc.stdout or "") + "\n" + (proc.stderr or ""))
        lines = [ln.strip() for ln in re.split(r"[\r\n]+", raw) if ln.strip()]
        output = "\n".join(lines[-10:]) if lines else f"exit {proc.returncode}"
        return proc.returncode == 0, output
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)


def _install_pack(
    tool,
    installed: bool,
    method: str,
    cli_path: str | None,
    resolved_path: str | None,
    can_install: bool,
    install_cmd: str | None,
    can_uninstall: bool,
    uninstall_cmd: str | None,
    uninstall_paths: list[str] | None = None,
    note: str | None = None,
    config_dir: str | None = None,
    config_exists: bool = False,
    running: bool = False,
    config_paths: list[str] | None = None,
    can_clean_config: bool = False,
) -> dict:
    return {
        "id": tool.id,
        "name": tool.name,
        "installed": bool(installed),
        "method": method,
        "cliPath": cli_path,
        "resolvedPath": resolved_path,
        "canInstall": bool(can_install),
        "installCmd": install_cmd,
        "canUninstall": bool(can_uninstall),
        "uninstallCmd": uninstall_cmd,
        "uninstallPaths": list(uninstall_paths or []),
        "note": note,
        "configDir": config_dir,
        "configExists": bool(config_exists),
        "running": bool(running),
        "configPaths": list(config_paths or []),
        "canCleanConfig": bool(can_clean_config),
    }


def _cli_uninstall_plan(
    tool,
    cli: str | None,
    method: str,
    detail: str | None,
    pm: dict,
    npm_pkg: str | None,
    brew_cask: str | None,
    brew_formula: str | None,
    winget_id: str | None,
    native_roots: tuple[tuple[str, ...], ...],
    extra_native_paths: list[Path] | None = None,
):
    if not cli:
        return False, None, None, [], None
    if method == "npm" and pm.get("npm") and npm_pkg:
        return True, f"npm uninstall -g {npm_pkg}", [pm["npm"], "uninstall", "-g", npm_pkg], [], None
    if method == "brew-cask" and pm.get("brew"):
        cask = detail or brew_cask
        if cask:
            return True, f"brew uninstall --cask {cask}", [pm["brew"], "uninstall", "--cask", cask], [], None
    if method == "brew" and pm.get("brew"):
        formula = detail or brew_formula
        if formula:
            return True, f"brew uninstall {formula}", [pm["brew"], "uninstall", formula], [], None
    if method == "winget" and pm.get("winget") and winget_id:
        return (
            True,
            f"winget uninstall --id {winget_id} -e --silent",
            [pm["winget"], "uninstall", "--id", winget_id, "-e", "--silent"],
            [],
            None,
        )
    if method == "native":
        raw_cands = [Path(cli)]
        try:
            if Path(cli).is_symlink():
                raw_cands.append(Path(cli).resolve())
        except OSError:
            pass
        for ep in extra_native_paths or []:
            if ep.exists() or ep.is_symlink():
                raw_cands.append(ep)
        paths: list[Path] = []
        seen: set[str] = set()
        for cand in raw_cands:
            if _is_safe_native_binary_path(cand, tool.home, native_roots):
                s = str(cand)
                if s not in seen:
                    seen.add(s)
                    paths.append(cand)
        if paths:
            return True, f"Remove native {tool.name} binary (keeps config & history)", None, paths, None
    if sys.platform == "win32" and method == "other" and pm.get("winget") and winget_id:
        return (
            True,
            f"winget uninstall --id {winget_id} -e --silent",
            [pm["winget"], "uninstall", "--id", winget_id, "-e", "--silent"],
            [],
            None,
        )
    return False, None, None, [], f"Installed at {cli} — remove manually or via its package manager."


def _finish_install_action(tool, action: str, ok: bool, output: str) -> dict:
    return {
        "tool": tool.id,
        "action": action,
        "ok": bool(ok),
        "output": output,
        "install": tool.install_info(),
        "version": tool.version_info(),
    }


def _cli_install_plan(
    tool,
    cli_name: str,
    config_dir: Path,
    running: bool,
    npm_pkg: str | None = None,
    brew_cask: str | None = None,
    brew_formula: str | None = None,
    winget_id: str | None = None,
    native_roots: tuple[tuple[str, ...], ...] = (),
    extra_native_paths: list[Path] | None = None,
    can_auto_install: bool = True,
    no_install_note: str | None = None,
    install_order: tuple[str, ...] = ("npm", "brew-cask", "brew", "winget"),
):
    cli = _find_cli(cli_name, tool.home)
    pm = _detect_pkg_managers(tool.home)
    method, resolved, detail = _detect_install_method(
        cli, tool.home, npm_pkg=npm_pkg, brew_cask=brew_cask, brew_formula=brew_formula, winget_id=winget_id
    )
    can_install = False
    install_cmd = None
    install_argv = None
    note = None

    if not cli:
        if not can_auto_install:
            note = no_install_note
        else:
            for src in install_order:
                if src == "winget" and sys.platform == "win32" and pm.get("winget") and winget_id:
                    can_install = True
                    install_cmd = f"winget install --id {winget_id} -e --accept-package-agreements --accept-source-agreements"
                    install_argv = [pm["winget"], "install", "--id", winget_id, "-e", "--accept-package-agreements", "--accept-source-agreements"]
                    break
                if src == "npm" and pm.get("npm") and npm_pkg:
                    can_install = True
                    install_cmd = f"npm install -g {npm_pkg}"
                    install_argv = [pm["npm"], "install", "-g", npm_pkg]
                    break
                if src == "brew-cask" and sys.platform != "win32" and pm.get("brew") and brew_cask:
                    can_install = True
                    install_cmd = f"brew install --cask {brew_cask}"
                    install_argv = [pm["brew"], "install", "--cask", brew_cask]
                    break
                if src == "brew" and sys.platform != "win32" and pm.get("brew") and brew_formula:
                    can_install = True
                    install_cmd = f"brew install {brew_formula}"
                    install_argv = [pm["brew"], "install", brew_formula]
                    break
            if not can_install:
                note = f"No supported package manager detected for {tool.name}."

    can_uninst, uninst_cmd, uninst_argv, native_paths, uninst_note = _cli_uninstall_plan(
        tool, cli, method, detail, pm, npm_pkg, brew_cask, brew_formula, winget_id, native_roots, extra_native_paths
    )
    if cli and uninst_note:
        note = uninst_note
    cfg_fn = getattr(tool, "config_paths", None)
    cfg_cands = cfg_fn() if callable(cfg_fn) else [config_dir]
    existing_cfg = [str(p) for p in cfg_cands if p.exists() or p.is_symlink()]
    pack = _install_pack(
        tool,
        installed=bool(cli),
        method=method,
        cli_path=cli,
        resolved_path=resolved,
        can_install=can_install,
        install_cmd=install_cmd,
        can_uninstall=can_uninst,
        uninstall_cmd=uninst_cmd,
        uninstall_paths=[str(p) for p in native_paths],
        note=note,
        config_dir=str(config_dir),
        config_exists=bool(existing_cfg),
        running=running,
        config_paths=existing_cfg,
        can_clean_config=(not cli) and bool(existing_cfg),
    )
    return pack, install_argv, uninst_argv, native_paths, native_roots


def _exec_cli_install(tool, pack, install_argv) -> dict:
    if pack["installed"]:
        return _finish_install_action(tool, "install", True, f"{tool.name} is already installed.")
    if not pack["canInstall"] or not install_argv:
        raise RuntimeError(pack.get("note") or f"{tool.name} cannot be installed automatically.")
    ok, output = _run_pkg_cmd(install_argv)
    return _finish_install_action(tool, "install", ok, output)


def _exec_cli_uninstall(tool, pack, uninst_argv, native_paths, native_roots) -> dict:
    if not pack["installed"]:
        return _finish_install_action(tool, "uninstall", True, f"{tool.name} is not installed.")
    if not pack["canUninstall"]:
        raise RuntimeError(pack.get("note") or f"{tool.name} cannot be uninstalled automatically.")
    if uninst_argv:
        ok, output = _run_pkg_cmd(uninst_argv)
        return _finish_install_action(tool, "uninstall", ok, output)
    if native_paths:
        removed, skipped = _remove_native_paths(native_paths, tool.home, native_roots)
        lines = [f"Removed: {p}" for p in removed] + [f"Skipped (missing): {p}" for p in skipped]
        lines.append("Preserved config & session history.")
        return _finish_install_action(tool, "uninstall", bool(removed), "\n".join(lines))
    raise RuntimeError(f"No uninstall action available for {tool.name}.")


UNIFIED_PRESETS = {
    "strict": {"approval": "strict", "sandbox": "on", "privacy": "max"},
    "balanced": {"approval": "balanced", "sandbox": "on", "privacy": "max"},
    "permissive": {"approval": "permissive", "sandbox": "on", "privacy": "max"},
}


def _normalize_policy(raw: dict | None) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    approval = raw.get("approval", "balanced")
    if approval not in ("strict", "balanced", "permissive"):
        raise ValueError(f"invalid approval posture: {approval}")
    sandbox = raw.get("sandbox", "on")
    if sandbox not in ("on", "off"):
        raise ValueError(f"invalid sandbox posture: {sandbox}")
    privacy = raw.get("privacy", "max")
    if privacy not in ("max", "default"):
        raise ValueError(f"invalid privacy posture: {privacy}")
    return {"approval": approval, "sandbox": sandbox, "privacy": privacy}


def _unified_target_for(tool_id: str, policy: dict) -> dict:
    a = policy["approval"]
    sb = policy["sandbox"]
    p = policy["privacy"]
    if tool_id == "claude":
        return {
            "defaultMode": {"strict": "default", "balanced": "acceptEdits", "permissive": "dontAsk"}[a],
            "disableTelemetry": (p == "max"),
        }
    if tool_id == "grok":
        return {
            "permission_mode": "always-approve" if a == "permissive" else "ask",
            "yolo": False,
        }
    if tool_id == "antigravity":
        return {
            "toolPermission": "always-proceed" if a == "permissive" else "ask",
            "enableTerminalSandbox": (sb == "on"),
            "allowNonWorkspaceAccess": (sb != "on"),
        }
    if tool_id == "codex":
        return {
            "approval_policy": {"strict": "untrusted", "balanced": "on-request", "permissive": "on-failure"}[a],
            "sandbox_mode": "workspace-write" if sb == "on" else "danger-full-access",
            "analytics": (p != "max"),
        }
    if tool_id == "opencode":
        return {
            "permission": "allow" if a == "permissive" else "ask",
            "share": "disabled" if p == "max" else "manual",
        }
    if tool_id == "vscode":
        return {
            "chat.permissions.default": "autopilot" if a == "permissive" else "default",
            "chat.agent.sandbox.enabled": "on" if sb == "on" else "off",
            "security.workspace.trust.enabled": (sb == "on"),
            "telemetry.telemetryLevel": "off" if p == "max" else "all",
        }
    if tool_id == "copilot":
        return {
            "defaultMode": "interactive",
            "defaultPermissionMode": {"strict": "manual", "balanced": "assisted", "permissive": "allow-all"}[a],
        }
    if tool_id == "ollama":
        return {
            "expose": False,
            "agent": (a == "permissive"),
            "browser": (sb != "on"),
            "airplane_mode": (p == "max"),
            "websearch_enabled": (p != "max"),
            "survey": (p != "max"),
        }
    if tool_id == "omlx":
        out = {
            "mcp.expose_tools": (a != "strict"),
            "claude_code.mode": "local" if p == "max" else "cloud",
        }
        if sb == "on":
            out["server.host"] = "127.0.0.1"
        return out
    if tool_id == "gemini":
        return {
            "general.defaultApprovalMode": "default" if a == "strict" else "auto_edit",
            "security.folderTrust.enabled": (sb == "on"),
            "tools.sandbox": (sb == "on"),
            "usageStatisticsEnabled": (p != "max"),
        }
    if tool_id == "cursor":
        return {
            "security.workspace.trust.enabled": (sb == "on"),
            "telemetry.telemetryLevel": "off" if p == "max" else "all",
        }
    if tool_id == "lmstudio":
        return {
            "developer.serveOnLocalNetwork": False,
            "developer.enableCORS": False,
        } if sb == "on" else {}
    return {}


_NON_PORTABLE_MARKERS = ("/users/", "c:\\users\\", "c:/users/", "/home/", "/volumes/", "\\\\")


def _is_portable_rule(rule: str) -> bool:
    if not isinstance(rule, str) or not rule.strip():
        return False
    low = rule.replace("/", "\\").lower()
    low_fwd = rule.lower()
    return not any(m in low or m in low_fwd for m in _NON_PORTABLE_MARKERS)


def _select_sync_tools(monitor, scope: str = "active", tool_ids: list[str] | None = None):
    if scope not in ("active", "installed", "all"):
        raise ValueError(f"invalid sync scope: {scope}")
    inst_map = {t.id: t.install_info() for t in monitor.tools}
    wanted = set(tool_ids) if tool_ids else None
    included_ids: set[str] = set()
    for t in monitor.tools:
        if wanted is not None and t.id not in wanted:
            continue
        info = inst_map[t.id]
        if scope == "all":
            included_ids.add(t.id)
        elif scope == "installed" and info["installed"]:
            included_ids.add(t.id)
        elif scope == "active" and (info["installed"] or info["configExists"]):
            included_ids.add(t.id)
    return included_ids, inst_map


def _tool_sync_diff(tool, policy: dict, included: bool, info: dict) -> dict:
    st = tool.settings_info()
    editable = bool(st.get("editable"))
    installed = bool(info.get("installed"))
    config_exists = bool(info.get("configExists"))
    if not included:
        return {
            "id": tool.id,
            "name": tool.name,
            "installed": installed,
            "configExists": config_exists,
            "editable": editable,
            "included": False,
            "status": "skip",
            "changes": [],
            "reason": "excluded by scope filter",
        }
    if not editable or not getattr(tool, "set_setting", None):
        return {
            "id": tool.id,
            "name": tool.name,
            "installed": installed,
            "configExists": config_exists,
            "editable": False,
            "included": True,
            "status": "skip",
            "changes": [],
            "reason": "config is non-JSON/comments or read-only",
        }
    ctrls = {c["key"]: c for c in (st.get("controls") or [])}
    targets = _unified_target_for(tool.id, policy)
    changes = []
    for k, target_val in targets.items():
        if k not in ctrls:
            continue
        cur_val = ctrls[k].get("value")
        if cur_val != target_val:
            changes.append({"key": k, "from": cur_val, "to": target_val})
    if tool.id == "copilot" and policy["privacy"] == "max":
        pr = tool.privacy()
        if pr.get("canDisableTelemetry"):
            changes.append({"key": "telemetry", "from": "on", "to": False})
    return {
        "id": tool.id,
        "name": tool.name,
        "installed": installed,
        "configExists": config_exists,
        "editable": True,
        "included": True,
        "status": "change" if changes else "match",
        "changes": changes,
        "reason": None,
    }


def _archive_config_paths(tool, backups: Backups) -> dict:
    info = tool.install_info()
    if info["installed"]:
        raise RuntimeError(f"Uninstall {tool.name} first before removing its config.")
    cfg_fn = getattr(tool, "config_paths", None)
    cands = [p for p in (cfg_fn() if callable(cfg_fn) else []) if p.exists() or p.is_symlink()]
    if not cands:
        return {
            "tool": tool.id,
            "action": "clean_config",
            "ok": True,
            "moved": [],
            "output": "No config files found.",
            "install": info,
        }

    home_res = tool.home.resolve()
    allowed_roots = [home_res]
    if sys.platform == "win32" and tool.home == Path.home():
        for envk in ("APPDATA", "LOCALAPPDATA"):
            val = os.environ.get(envk)
            if val:
                allowed_roots.append(Path(val).resolve())
    backups_res = backups.root.resolve()

    validated: list[Path] = []
    seen_norm: set[Path] = set()
    for p in cands:
        try:
            p_norm = p.parent.resolve() / p.name
        except OSError as e:
            raise PermissionError(f"Refusing to archive invalid path {p}: {e}") from e
        if p_norm == backups_res or p_norm.is_relative_to(backups_res):
            raise PermissionError(f"Refusing to archive backup directory: {p}")
        if not any(p_norm != root and p_norm.is_relative_to(root) for root in allowed_roots):
            raise PermissionError(f"Refusing to archive path outside home/appdata: {p}")
        if p_norm not in seen_norm:
            seen_norm.add(p_norm)
            validated.append(p)

    stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 10**6:06d}"
    dest = backups.root / f"removed_config_{tool.id}.{stamp}"
    dest.mkdir(parents=True, exist_ok=True)
    moved: list[str] = []
    for idx, p in enumerate(validated):
        target = dest / p.name
        if target.exists() or target.is_symlink():
            target = dest / f"{idx}_{p.name}"
        shutil.move(str(p), str(target))
        moved.append(str(p))

    lines = [f"Moved to backup: {m}" for m in moved] + [f"Backup: {dest}"]
    return {
        "tool": tool.id,
        "action": "clean_config",
        "ok": True,
        "backupDir": str(dest),
        "moved": moved,
        "output": "\n".join(lines),
        "install": tool.install_info(),
    }


def _desktop_install_plan(
    tool,
    mac_app: str | None,
    cli_name: str | None,
    config_dir: Path,
    running: bool,
    brew_cask: str | None = None,
    brew_formula: str | None = None,
    winget_id: str | None = None,
    download_url: str | None = None,
    mac_only_note: str | None = None,
):
    pm = _detect_pkg_managers(tool.home)
    app_path = None
    if mac_app and sys.platform == "darwin":
        for cand in (Path("/Applications") / f"{mac_app}.app", tool.home / "Applications" / f"{mac_app}.app"):
            if cand.exists():
                app_path = str(cand)
                break
    elif sys.platform == "win32":
        app_path = _win_app_exe(tool.id)
    cli = _find_cli(cli_name, tool.home) if cli_name else None
    installed = bool(app_path or cli)
    primary_path = app_path or cli
    resolved = primary_path
    if primary_path:
        try:
            resolved = str(Path(primary_path).resolve())
        except OSError:
            resolved = primary_path

    method = "none"
    can_install = False
    install_cmd = None
    install_argv = None
    can_uninst = False
    uninst_cmd = None
    uninst_argv = None
    note = None

    if not installed:
        if mac_only_note and sys.platform != "darwin":
            note = mac_only_note
        elif sys.platform == "win32" and pm.get("winget") and winget_id:
            can_install = True
            install_cmd = f"winget install --id {winget_id} -e --accept-package-agreements --accept-source-agreements"
            install_argv = [pm["winget"], "install", "--id", winget_id, "-e", "--accept-package-agreements", "--accept-source-agreements"]
        elif sys.platform == "darwin" and pm.get("brew") and brew_cask:
            can_install = True
            install_cmd = f"brew install --cask {brew_cask}"
            install_argv = [pm["brew"], "install", "--cask", brew_cask]
        elif sys.platform == "darwin" and pm.get("brew") and brew_formula:
            can_install = True
            install_cmd = f"brew install {brew_formula}"
            install_argv = [pm["brew"], "install", brew_formula]
        elif download_url:
            note = f"Download from {download_url}"
    else:
        if sys.platform == "darwin":
            cask_exists = bool(
                brew_cask
                and (
                    (Path("/opt/homebrew/Caskroom") / brew_cask).exists()
                    or (Path("/usr/local/Caskroom") / brew_cask).exists()
                )
            )
            lr = (resolved or "").lower()
            if pm.get("brew") and cask_exists:
                method = "brew-cask"
                can_uninst = True
                uninst_cmd = f"brew uninstall --cask {brew_cask}"
                uninst_argv = [pm["brew"], "uninstall", "--cask", brew_cask]
            elif pm.get("brew") and brew_formula and "/cellar/" in lr:
                method = "brew"
                can_uninst = True
                uninst_cmd = f"brew uninstall {brew_formula}"
                uninst_argv = [pm["brew"], "uninstall", brew_formula]
            else:
                method = "app"
                if mac_app and app_path:
                    note = f"Drag {mac_app}.app from /Applications to Trash to uninstall."
                else:
                    note = f"Remove {tool.name} manually or via its package manager."
        elif sys.platform == "win32":
            method = "app"
            if pm.get("winget") and winget_id:
                can_uninst = True
                uninst_cmd = f"winget uninstall --id {winget_id} -e --silent"
                uninst_argv = [pm["winget"], "uninstall", "--id", winget_id, "-e", "--silent"]
            else:
                note = f"Uninstall via Windows Settings -> Apps -> {tool.name}."
        else:
            method = "app"
            note = f"Remove {tool.name} via your OS package manager."

    cfg_fn = getattr(tool, "config_paths", None)
    cfg_cands = cfg_fn() if callable(cfg_fn) else [config_dir]
    existing_cfg = [str(p) for p in cfg_cands if p.exists() or p.is_symlink()]
    pack = _install_pack(
        tool,
        installed=installed,
        method=method,
        cli_path=primary_path,
        resolved_path=resolved,
        can_install=can_install,
        install_cmd=install_cmd,
        can_uninstall=can_uninst,
        uninstall_cmd=uninst_cmd,
        uninstall_paths=[],
        note=note,
        config_dir=str(config_dir),
        config_exists=bool(existing_cfg),
        running=running,
        config_paths=existing_cfg,
        can_clean_config=(not installed) and bool(existing_cfg),
    )
    return pack, install_argv, uninst_argv


def _mcp_json_entry(path: Path, known_files: set[str]):
    if not path.is_file():
        return None
    data, err = load_json(path)
    editable = err is None and isinstance(data, dict)
    if not editable:
        data, err = load_jsonc(path)
    rules = {}
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if isinstance(servers, dict) and servers:
        names = sorted(str(k) for k in servers.keys())
        rules["mcpServers"] = names
        cmds = []
        for k in names:
            v = servers.get(k)
            if isinstance(v, dict):
                cmd = v.get("command") or v.get("url")
                if cmd:
                    args = v.get("args") if isinstance(v.get("args"), list) else []
                    tail = " ".join(str(a) for a in args[:3])
                    cmds.append(f"{k}: {cmd}" + (f" {tail}" if tail else ""))
        if cmds:
            rules["mcp targets"] = cmds
        if editable:
            known_files.add(str(path))
    if not rules and err is None:
        return None
    return file_entry(path, "mcp", rules, err, {"mcpServers"} if editable and "mcpServers" in rules else set())


def _remove_mcp_server(path: Path, rule: str, backups: Backups) -> int:
    data, err = load_json(path)
    if err or not isinstance(data, dict):
        raise ValueError(f"cannot parse {path}: {err}")
    servers = data.get("mcpServers")
    if not isinstance(servers, dict) or rule not in servers:
        raise KeyError(rule)
    servers.pop(rule, None)
    backups.write_json(path, data)
    return 1


def _uri_key_from_item(item: dict):
    uri = item.get("uri") if isinstance(item.get("uri"), dict) else {}
    scheme = uri.get("scheme")
    if scheme == "file":
        return (uri.get("fsPath") or uri.get("path") or ""), False
    if scheme:
        path = uri.get("external") or f"{scheme}://{uri.get('authority', '')}{uri.get('path', '')}"
        return path, True
    return "", True


# ---------- tools ----------
class ClaudeTool:
    id = "claude"
    name = "Claude Code"
    _cli_name = "claude"

    def __init__(self, home: Path, backups: Backups):
        self.home = home
        self.backups = backups
        self.claude_json = home / ".claude.json"
        self.global_files = [
            (home / ".claude" / "settings.json", "user"),
            (home / ".claude" / "settings.local.json", "user (local)"),
        ]
        self.known_files: set[str] = set()
        self.known_paths: set[str] = set()

    def _rules_from(self, f: Path, scope: str):
        data, err = load_json(f)
        perms = (data or {}).get("permissions", {}) if isinstance(data, dict) else {}
        rules = {k: rule_list(perms.get(k)) for k in CLAUDE_KINDS}
        if f.is_file():
            self.known_files.add(str(f))
        return file_entry(f, scope, rules, err, set(CLAUDE_KINDS) if err is None else set())

    def _project_files(self, proj: Path):
        roots = [proj]
        gr = git_root(proj)
        if gr and gr != proj and gr != self.home:
            roots.append(gr)
        out = []
        for r in roots:
            for name, scope in (("settings.local.json", "local"), ("settings.json", "shared")):
                f = r / ".claude" / name
                if f.is_file():
                    label = scope + ("" if r == proj else " (git root)")
                    out.append(self._rules_from(f, label))
        return out

    def scan(self):
        self.known_files = set()
        self.known_paths = set()
        cfg, err = load_json(self.claude_json)
        projects = []
        for path, entry in ((cfg or {}).get("projects") or {}).items():
            entry = entry if isinstance(entry, dict) else {}
            p = Path(path)
            exists = p.is_dir()
            self.known_paths.add(path)
            projects.append({
                "path": path,
                "exists": exists,
                "trusted": bool(entry.get("hasTrustDialogAccepted")),
                "trustLabel": "trusted" if entry.get("hasTrustDialogAccepted") else "not trusted",
                "wide": is_wide(path, self.home),
                "source": "record",
                "forgettable": True,
                "legacy": [x for x in (entry.get("allowedTools") or []) if isinstance(x, str)],
                "files": self._project_files(p) if exists else [],
            })
        globals_ = []
        for f, scope in self.global_files:
            if f.exists():
                globals_.append(self._rules_from(f, scope))
        running = proc_running(("claude",))
        warnings = []
        if err:
            warnings.append(f"Cannot parse {self.claude_json.name}: {err}")
        if running:
            warnings.append("Claude Code is running. It rewrites ~/.claude.json while open, so trust edits may be overwritten. Close it before untrusting or forgetting folders. Rule removal is safe while running.")
        return self._pack(projects, globals_, warnings, str(self.claude_json), running, None)

    def _pack(self, projects, globals_, warnings, config_path, running, mode):
        projects.sort(key=lambda x: (x["exists"], x["trusted"] is True, x["path"].lower()))
        app_name = APPS.get(self.id)
        has_app = False
        if app_name:
            if sys.platform == "darwin":
                has_app = bool(
                    (Path("/Applications") / f"{app_name}.app").exists()
                    or (self.home / "Applications" / f"{app_name}.app").exists()
                )
            elif sys.platform == "win32":
                has_app = _win_app_exe(self.id) is not None
        cli_name = getattr(self, "_cli_name", None)
        installed = bool(has_app or (cli_name and _find_cli(cli_name, self.home)))
        return {
            "id": self.id,
            "name": self.name,
            "installed": installed,
            "configPath": config_path,
            "running": bool(running),
            "mode": mode,
            "warnings": warnings,
            "globals": globals_,
            "projects": projects,
            "app": app_name if has_app else None,
            "privacy": self.privacy(),
            "settings": self.settings_info(),
        }

    def _edit_projects(self, fn):
        cfg, err = load_json(self.claude_json)
        if err or not isinstance(cfg, dict):
            raise ValueError(f"cannot parse {self.claude_json}: {err}")
        n = fn(cfg.setdefault("projects", {}))
        self.backups.write_json(self.claude_json, cfg)
        return n

    def untrust(self, path):
        if path not in self.known_paths:
            raise PermissionError("path not in last scan")

        def fn(pr):
            if path not in pr or not isinstance(pr[path], dict):
                raise KeyError(path)
            pr[path]["hasTrustDialogAccepted"] = False
            return 1
        return self._edit_projects(fn)

    def forget(self, paths):
        paths = [p for p in paths if p in self.known_paths]

        def fn(pr):
            n = 0
            for p in paths:
                if pr.pop(p, None) is not None:
                    n += 1
            return n
        return self._edit_projects(fn)

    def missing(self):
        cfg, _ = load_json(self.claude_json)
        return [p for p in ((cfg or {}).get("projects") or {}) if not Path(p).is_dir()]

    def remove_rule(self, file, kind, rule):
        if file not in self.known_files:
            raise PermissionError("file not in last scan")
        if kind not in CLAUDE_KINDS:
            raise ValueError("bad kind")
        f = Path(file)
        data, err = load_json(f)
        if err or not isinstance(data, dict):
            raise ValueError(f"cannot parse {file}: {err}")
        lst = data.setdefault("permissions", {}).get(kind)
        if not isinstance(lst, list) or rule not in lst:
            raise KeyError(rule)
        lst.remove(rule)
        self.backups.write_json(f, data)
        return 1

    def _local_7d_stats(self):
        proj_dir = self.home / ".claude" / "projects"
        if not proj_dir.is_dir():
            return []
        cutoff = time.time() - 7 * 86400
        tok_out = tok_total = sessions = 0
        for f in proj_dir.glob("*/*.jsonl"):
            try:
                if f.stat().st_mtime < cutoff:
                    continue
                sessions += 1
                with f.open("r", encoding="utf-8", errors="ignore") as fh:
                    for ln in fh:
                        if '"usage"' not in ln:
                            continue
                        try:
                            obj = json.loads(ln)
                        except json.JSONDecodeError:
                            continue
                        msg = obj.get("message") if isinstance(obj, dict) else None
                        u = msg.get("usage") if isinstance(msg, dict) else None
                        if isinstance(u, dict):
                            t_in = int(u.get("input_tokens") or 0)
                            t_o = int(u.get("output_tokens") or 0)
                            t_cr = int(u.get("cache_read_input_tokens") or 0)
                            t_cw = int(u.get("cache_creation_input_tokens") or 0)
                            tok_out += t_o
                            tok_total += t_in + t_o + t_cr + t_cw
            except OSError:
                continue
        if not sessions:
            return []
        return [
            {"label": "7d sessions", "value": str(sessions)},
            {"label": "7d output", "value": _fmt_tokens(tok_out)},
            {"label": "7d total", "value": _fmt_tokens(tok_total)},
        ]

    def usage(self):
        stats = self._local_7d_stats()
        cfg, err = load_json(self.claude_json)
        if err:
            return _usage_pack(self, "unavailable", "~/.claude.json", note=f"Parse error: {err}", stats=stats)
        cached = cfg.get("cachedUsageUtilization") if isinstance(cfg, dict) else None
        if not isinstance(cached, dict) or not isinstance(cached.get("utilization"), dict):
            return _usage_pack(self, "unavailable", "local logs + ~/.claude.json", note="No cached rate limit yet — run /usage in Claude Code.", stats=stats)
        util = cached["utilization"]
        fetched_ms = cached.get("fetchedAtMs")
        updated_at = _fmt_epoch(fetched_ms / 1000.0, with_year=True) if isinstance(fetched_ms, (int, float)) else None
        now = time.time()
        limits = []
        any_stale = False
        for key, label in (("five_hour", "5-hour"), ("seven_day", "7-day")):
            entry = util.get(key)
            if not isinstance(entry, dict) or entry.get("utilization") is None:
                continue
            pct = float(entry["utilization"])
            reset_ts, reset_str = _fmt_iso(entry.get("resets_at"))
            if reset_ts is not None and reset_ts <= now:
                any_stale = True
                limits.append(_limit_item(label, 0.0, f"window reset (was {pct:.0f}%)", reset=True))
            else:
                limits.append(_limit_item(label, pct, reset_str))
        plan = "Opus default" if cfg.get("hasOpusPlanDefault") else None
        status = "stale" if any_stale or not limits else "ok"
        note = "Rate limits are cached — run /usage in Claude Code to refresh." if any_stale else None
        return _usage_pack(self, status, "local 7d + cached limits", plan=plan, updated_at=updated_at, note=note, limits=limits, stats=stats)

    def version_info(self):
        cli = _find_cli("claude", self.home)
        if not cli:
            return _version_pack(self, None, None, False, "claude", can_update=False, note="claude CLI not found.")
        installed, ierr = _run_cli_version(cli)
        latest, lerr = _fetch_npm_latest("@anthropic-ai/claude-code")
        avail = _version_lt(installed, latest)
        note = f"Check failed: {lerr}" if lerr else (ierr if not installed else None)
        return _version_pack(self, installed, latest, avail, "npm (@anthropic-ai/claude-code)", note=note, update_cmd="claude update")

    def update(self):
        cli = _find_cli("claude", self.home)
        if not cli:
            raise FileNotFoundError("claude CLI not found")
        return _run_update_cmd(self, [cli, "update"])

    def privacy(self):
        flags = {}
        keys = (
            "DISABLE_TELEMETRY",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
            "DISABLE_ERROR_REPORTING",
            "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY",
        )
        for k in keys:
            if k in os.environ:
                flags[k] = str(os.environ[k])
        for f, _ in self.global_files:
            data, _ = load_json(f)
            env_map = data.get("env") if isinstance(data, dict) else None
            if isinstance(env_map, dict):
                for k in keys:
                    if k in env_map:
                        flags[k] = str(env_map[k])

        cfg, _ = load_json(self.claude_json)
        acct = cfg.get("oauthAccount") if isinstance(cfg, dict) and isinstance(cfg.get("oauthAccount"), dict) else {}
        billing = acct.get("billingType") if isinstance(acct.get("billingType"), str) else None

        telem_off = _env_truthy(flags.get("DISABLE_TELEMETRY")) or _env_truthy(
            flags.get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
        )
        status = "account" if telem_off else "telemetry"
        label = "Check account" if telem_off else "Telemetry on"
        training = "Account setting — turn off 'Help improve Claude' in Claude settings (not readable locally)."
        telemetry = "Disabled locally" if telem_off else "Enabled (default — set DISABLE_TELEMETRY=1 to opt out)"
        details = [f"{k}={v}" for k, v in sorted(flags.items())]
        if billing:
            details.append(f"billingType={billing}")
        can_disable = False
        disable_hint = None
        if not telem_off:
            _, ferr = load_json(self.global_files[0][0])
            if ferr is None:
                can_disable = True
                disable_hint = 'Adds "env": { "DISABLE_TELEMETRY": "1" } to ~/.claude/settings.json (existing keys preserved, backed up first).'
        return _privacy_pack(
            self,
            status,
            label,
            training,
            telemetry,
            "https://claude.ai/settings/data-privacy-controls",
            "Claude Privacy",
            details,
            can_disable,
            disable_hint,
        )

    def disable_telemetry(self):
        f = self.global_files[0][0]
        if f.is_file():
            data, err = load_json(f)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {f}: {err}")
        else:
            data = {}
        env = data.setdefault("env", {})
        if not isinstance(env, dict):
            raise ValueError(f"{f}: env is not an object")
        env["DISABLE_TELEMETRY"] = "1"
        self.backups.write_json(f, data)
        return 1

    def settings_info(self):
        f = self.global_files[0][0]
        data, err = load_json(f)
        editable = err is None and (data is None or isinstance(data, dict))
        cfg = data if isinstance(data, dict) else {}
        perms = cfg.get("permissions") if isinstance(cfg.get("permissions"), dict) else {}
        mode = perms.get("defaultMode") if isinstance(perms.get("defaultMode"), str) else "default"
        telem_off = _env_truthy(os.environ.get("DISABLE_TELEMETRY")) or _env_truthy(
            os.environ.get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
        )
        for gf, _ in self.global_files:
            gd, _ = load_json(gf)
            emap = gd.get("env") if isinstance(gd, dict) and isinstance(gd.get("env"), dict) else {}
            if _env_truthy(emap.get("DISABLE_TELEMETRY")) or _env_truthy(emap.get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")):
                telem_off = True
        controls = [
            {
                "key": "defaultMode",
                "label": "Permission mode",
                "type": "select",
                "value": mode,
                "options": ["default", "acceptEdits", "plan", "dontAsk", "bypassPermissions"],
                "warn": ["bypassPermissions", "dontAsk"],
            },
            {
                "key": "disableTelemetry",
                "label": "Disable telemetry (DISABLE_TELEMETRY=1)",
                "type": "bool",
                "value": telem_off,
                "warn": [False],
            },
        ]
        return _settings_pack(
            mode,
            "Built-in tool permissions",
            editable=editable,
            controls=controls if editable else [],
            add_rule_kinds=CLAUDE_KINDS if editable else [],
            rule_placeholder="e.g. Bash(git status) or Read(~/Projects/**)",
        )

    def set_setting(self, key: str, value):
        f = self.global_files[0][0]
        if f.is_file():
            data, err = load_json(f)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {f}: {err}")
        else:
            data = {}
        if key == "defaultMode":
            valid = ("default", "acceptEdits", "plan", "dontAsk", "bypassPermissions")
            if value not in valid:
                raise ValueError(f"invalid defaultMode: {value}")
            perms = data.setdefault("permissions", {})
            if not isinstance(perms, dict):
                raise ValueError("permissions is not an object")
            if value == "default":
                perms.pop("defaultMode", None)
                if not perms:
                    data.pop("permissions", None)
            else:
                perms["defaultMode"] = value
        elif key == "disableTelemetry":
            if not isinstance(value, bool):
                raise ValueError("disableTelemetry must be boolean")
            env = data.setdefault("env", {})
            if not isinstance(env, dict):
                raise ValueError("env is not an object")
            if value:
                env["DISABLE_TELEMETRY"] = "1"
            else:
                env.pop("DISABLE_TELEMETRY", None)
                if not env:
                    data.pop("env", None)
        else:
            raise ValueError(f"unknown Claude setting: {key}")
        self.backups.write_json(f, data)
        return 1

    def add_rule(self, kind: str, rule: str):
        if kind not in CLAUDE_KINDS:
            raise ValueError("bad kind")
        rule = str(rule or "").strip()
        if not rule:
            raise ValueError("rule cannot be empty")
        f = self.global_files[0][0]
        if f.is_file():
            data, err = load_json(f)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {f}: {err}")
        else:
            data = {}
        perms = data.setdefault("permissions", {})
        if not isinstance(perms, dict):
            raise ValueError("permissions is not an object")
        items = perms.setdefault(kind, [])
        if not isinstance(items, list):
            raise ValueError(f"permissions.{kind} is not a list")
        if rule not in items:
            items.append(rule)
        self.backups.write_json(f, data)
        return 1

    def config_paths(self) -> list[Path]:
        return [self.home / ".claude", self.claude_json]

    def _install_plan(self):
        return _cli_install_plan(
            self,
            "claude",
            self.home / ".claude",
            proc_running(("claude",)),
            npm_pkg="@anthropic-ai/claude-code",
            brew_cask="claude-code",
            winget_id="Anthropic.ClaudeCode",
            native_roots=((".local", "bin"), (".local", "share", "claude")),
            extra_native_paths=[self.home / ".local" / "share" / "claude" / "versions"],
            install_order=("winget", "npm", "brew-cask") if sys.platform == "win32" else ("npm", "brew-cask"),
        )

    def install_info(self):
        return self._install_plan()[0]

    def install(self):
        pack, install_argv, _, _, _ = self._install_plan()
        return _exec_cli_install(self, pack, install_argv)

    def uninstall(self):
        pack, _, uninst_argv, native_paths, native_roots = self._install_plan()
        return _exec_cli_uninstall(self, pack, uninst_argv, native_paths, native_roots)


class GrokTool:
    id = "grok"
    name = "Grok"
    _cli_name = "grok"

    def __init__(self, home: Path, backups: Backups):
        self.home = home
        self.backups = backups
        self.trust_file = home / ".grok" / "trusted_folders.toml"
        self.config_file = home / ".grok" / "config.toml"
        self.sessions = home / ".grok" / "sessions"
        self.bot_settings = home / ".grokbot" / "settings.json"
        self.known_files: set[str] = set()
        self.known_paths: set[str] = set()

    def _session_paths(self):
        out = []
        if not self.sessions.is_dir():
            return out
        for child in self.sessions.iterdir():
            if not child.is_dir():
                continue
            path = unquote(child.name)
            if path.startswith("/") and path not in out:
                out.append(path)
        return out

    def _permission_toml(self, path: Path, scope: str):
        data, err = load_toml(path)
        rules = {}
        editable = set()
        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(value, list) and value and all(isinstance(x, str) for x in value):
                    rules[key] = list(value)
                    editable.add(key)
        if path.is_file() and err is None:
            self.known_files.add(str(path))
        if not rules and err is None:
            return None
        return file_entry(path, scope, rules, err, editable)

    def _config_rules(self, path: Path, scope: str):
        data, err = load_toml(path)
        rules = {}
        editable = set()
        perm = (data or {}).get("permission") if isinstance(data, dict) else None
        if isinstance(perm, dict):
            for kind in ("allow", "ask", "deny"):
                items = rule_list(perm.get(kind))
                if items:
                    rules[kind] = items
                    editable.add(kind)
            for row in perm.get("rules") or []:
                if isinstance(row, dict):
                    text = " ".join(str(row.get(k, "")) for k in ("action", "tool", "pattern") if row.get(k))
                    rules.setdefault("rules", []).append(text)
        if path.is_file() and err is None and rules:
            self.known_files.add(str(path))
        if not rules and err is None:
            return None
        return file_entry(path, scope, rules, err, editable)

    def scan(self):
        self.known_files = set()
        self.known_paths = set()
        doc, err = load_toml(self.trust_file)
        recorded = {}
        if isinstance(doc, dict):
            folders = doc.get("folders") or {}
            if isinstance(folders, dict):
                for path, entry in folders.items():
                    entry = entry if isinstance(entry, dict) else {}
                    recorded[str(path)] = bool(entry.get("trusted"))
        projects = []
        seen = set()
        for path, trusted in recorded.items():
            seen.add(path)
            self.known_paths.add(path)
            p = Path(path)
            projects.append(self._project(path, p.is_dir(), trusted, "trusted" if trusted else "not trusted", "record"))
        for path in self._session_paths():
            if path in seen:
                self._attach_session_rules(projects, path)
                continue
            self.known_paths.add(path)
            projects.append(self._project(path, Path(path).is_dir(), None, "no trust record", "opened"))
        cfg, cfg_err = load_toml(self.config_file)
        mode = None
        if isinstance(cfg, dict):
            mode = ((cfg.get("ui") or {}) if isinstance(cfg.get("ui"), dict) else {}).get("permission_mode")
        globals_ = []
        if self.config_file.is_file():
            entry = self._config_rules(self.config_file, "user")
            if entry:
                globals_.append(entry)
            elif cfg_err:
                globals_.append(file_entry(self.config_file, "user", {}, cfg_err, set()))
        bot_mode = None
        bot, _ = load_json(self.bot_settings)
        if isinstance(bot, dict) and isinstance(bot.get("localToolPermission"), str):
            bot_mode = bot["localToolPermission"]
        running = proc_running(("grok",))
        warnings = []
        if err:
            warnings.append(f"Cannot parse {self.trust_file.name}: {err}")
        if not self.trust_file.exists():
            warnings.append("No ~/.grok/trusted_folders.toml yet. Grok has no saved folder allow-list. Folders below are places a Grok session has been opened.")
        if mode == "always-approve":
            warnings.append("Grok's permission mode is always-approve (~/.grok/config.toml). Tool calls run without a prompt, except deny rules and hooks.")
        if bot_mode:
            warnings.append(f"Grok Bot (the desktop app) local tools are set to {bot_mode!r}. That app does not keep a folder list.")
        if running:
            warnings.append("Grok is running. It may rewrite ~/.grok/trusted_folders.toml. Close it before changing trust.")
        mode_text = None
        if mode or bot_mode:
            bits = []
            if mode:
                bits.append(f"CLI {mode}")
            if bot_mode:
                bits.append(f"Grok Bot local tools {bot_mode}")
            mode_text = " · ".join(bits)
        return ClaudeTool._pack(self, projects, globals_, warnings, str(self.trust_file), running, mode_text)

    def _project(self, path, exists, trusted, label, source):
        files = []
        p = Path(path)
        if exists:
            roots = [p]
            gr = git_root(p)
            if gr and gr != p and gr != self.home:
                roots.append(gr)
            for r in roots:
                f = r / ".grok" / "config.toml"
                if f.is_file():
                    entry = self._config_rules(f, "project" + ("" if r == p else " (git root)"))
                    if entry:
                        files.append(entry)
        if self.sessions.is_dir():
            for child in self.sessions.iterdir():
                if child.is_dir() and unquote(child.name) == path:
                    for perm in sorted(child.glob("permission_*.toml")):
                        entry = self._permission_toml(perm, "remembered")
                        if entry:
                            files.append(entry)
                    break
        return {
            "path": path,
            "exists": exists,
            "trusted": trusted,
            "trustLabel": label,
            "wide": is_wide(path, self.home),
            "source": source,
            "forgettable": True,
            "legacy": [],
            "files": files,
        }

    def _attach_session_rules(self, projects, path):
        for proj in projects:
            if proj["path"] == path:
                extra = self._project(path, Path(path).is_dir(), proj["trusted"], proj["trustLabel"], proj["source"])
                proj["files"] = extra["files"]
                return

    def _read_trust(self):
        if not self.trust_file.exists():
            return ""
        return self.trust_file.read_text(encoding="utf-8")

    def _set_trust(self, path, trusted: bool):
        if path not in self.known_paths:
            raise PermissionError("path not in last scan")
        if path in (str(self.home), "/"):
            raise ValueError("Grok refuses to record trust for your home folder or the filesystem root")
        if trusted and not Path(path).is_dir():
            raise ValueError("folder does not exist")
        if self.trust_file.exists():
            _doc, err = load_toml(self.trust_file)
            if err:
                raise ValueError(f"cannot parse {self.trust_file}: {err}")
        updated = upsert_toml_table(self._read_trust(), "folders", path, [
            "trusted = " + ("true" if trusted else "false"),
            f"decided_at = {int(time.time())}",
        ])
        self.backups.write_text(self.trust_file, updated, 0o600)
        return 1

    def trust(self, path):
        return self._set_trust(path, True)

    def untrust(self, path):
        return self._set_trust(path, False)

    def _session_dir_for(self, path: str):
        if not self.sessions.is_dir():
            return None
        for child in self.sessions.iterdir():
            if child.is_dir() and unquote(child.name) == path:
                return child
        return None

    def forget(self, paths):
        targets = [p for p in paths if p in self.known_paths]
        if not targets:
            return 0
        text = ""
        if self.trust_file.exists():
            text = self.trust_file.read_text(encoding="utf-8")
            try:
                tomllib.loads(text)
            except tomllib.TOMLDecodeError as e:
                raise ValueError(f"cannot parse {self.trust_file}: {e}") from e
        n = 0
        trust_changed = False
        missed = []
        for path in targets:
            touched = False
            if text:
                updated = _drop_table_text(text, "folders", path, {"trusted", "decided_at"})
                if updated is not None:
                    text = updated
                    trust_changed = True
                    touched = True
            if not touched or not Path(path).is_dir():
                sdir = self._session_dir_for(path)
                if sdir is not None:
                    self.backups.archive_dir(sdir)
                    touched = True
            if touched:
                n += 1
            else:
                missed.append(path)
        if trust_changed:
            self.backups.write_text(self.trust_file, text, 0o600)
        if missed:
            raise KeyError(missed[0])
        return n

    def missing(self):
        paths = []
        doc, err = load_toml(self.trust_file)
        if not err and isinstance(doc, dict):
            folders = doc.get("folders") or {}
            if isinstance(folders, dict):
                paths.extend(p for p in folders if isinstance(p, str))
        for p in self._session_paths():
            if p not in paths:
                paths.append(p)
        return [p for p in paths if not Path(p).is_dir()]

    def remove_rule(self, file, kind, rule):
        if file not in self.known_files:
            raise PermissionError("file not in last scan")
        f = Path(file)
        text = f.read_text(encoding="utf-8")
        updated = remove_toml_string(text, kind, rule)
        self.backups.write_text(f, updated)
        return 1

    def _indexed_sessions_count(self) -> int:
        db = self.sessions / "session_search.sqlite"
        if not db.is_file():
            return 0
        conn = None
        try:
            conn = _sqlite_ro(db, timeout=1.0)
            row = conn.execute("SELECT COUNT(*) FROM session_docs").fetchone()
            return int(row[0]) if row else 0
        except sqlite3.Error:
            return 0
        finally:
            if conn is not None:
                conn.close()

    def usage(self):
        sessions_count = len(self._session_paths())
        stats = [{"label": "Session folders", "value": str(sessions_count)}]
        indexed = self._indexed_sessions_count()
        if indexed > 0:
            stats.append({"label": "Indexed sessions", "value": str(indexed)})
        cli = _find_cli("grok", self.home)
        if not cli:
            return _usage_pack(self, "unavailable", "grok usage", note="grok CLI not found.", stats=stats)
        try:
            proc = subprocess.run(_cmd_args([cli, "usage", "--json"]), capture_output=True, text=True, timeout=6, **_SUBPROC_KW)
        except (OSError, subprocess.TimeoutExpired) as e:
            return _usage_pack(self, "unavailable", "grok usage", note=str(e), stats=stats)
        if proc.returncode == 0 and proc.stdout.strip():
            try:
                data = json.loads(proc.stdout)
                limits = []

                def collect_limits(node, prefix=""):
                    if isinstance(node, dict):
                        if "used_percent" in node or "remaining_percent" in node or "utilization" in node:
                            used = node.get("used_percent", node.get("utilization"))
                            if used is None and node.get("remaining_percent") is not None:
                                used = 100.0 - float(node["remaining_percent"])
                            res_raw = node.get("resets_at")
                            res_str = _fmt_iso(res_raw)[1] if isinstance(res_raw, str) else _fmt_epoch(res_raw)
                            limits.append(_limit_item(prefix or "Usage", float(used) if used is not None else None, res_str))
                        else:
                            for k, v in node.items():
                                collect_limits(v, f"{prefix} · {k}".strip(" ·") if prefix else str(k))
                    elif isinstance(node, list):
                        for item in node:
                            if isinstance(item, dict):
                                lbl = str(item.get("name") or item.get("label") or prefix or "Usage")
                                collect_limits(item, lbl)

                collect_limits(data)
                if limits:
                    return _usage_pack(self, "ok", "live (grok usage)", limits=limits, stats=stats)
            except json.JSONDecodeError:
                pass
        return _usage_pack(
            self,
            "unavailable",
            "grok usage",
            note="Quota needs an active Grok session — run /usage inside Grok.",
            stats=stats,
        )

    def version_info(self):
        cli = _find_cli("grok", self.home)
        if not cli:
            return _version_pack(self, None, None, False, "grok", can_update=False, note="grok CLI not found.")
        try:
            proc = subprocess.run(_cmd_args([cli, "update", "--check", "--json"]), capture_output=True, text=True, timeout=8, **_SUBPROC_KW)
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                if isinstance(data, dict):
                    cur, _ = _parse_semver(data.get("currentVersion"))
                    lat, _ = _parse_semver(data.get("latestVersion"))
                    avail = bool(data.get("updateAvailable")) or _version_lt(cur, lat)
                    err = data.get("error")
                    return _version_pack(self, cur, lat, avail, "grok update --check", note=err, update_cmd="grok update")
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
            err_note = str(e)
        else:
            err_note = "Could not check latest Grok version."
        installed, ierr = _run_cli_version(cli)
        return _version_pack(self, installed, None, False, "grok --version", note=err_note or ierr, update_cmd="grok update")

    def update(self):
        cli = _find_cli("grok", self.home)
        if not cli:
            raise FileNotFoundError("grok CLI not found")
        return _run_update_cmd(self, [cli, "update"])

    def privacy(self):
        doc, _ = load_toml(self.config_file)
        priv = doc.get("privacy") if isinstance(doc, dict) and isinstance(doc.get("privacy"), dict) else {}
        details = [f"{k}={priv[k]}" for k in sorted(priv.keys())]
        for k in ("opt_out", "disable_telemetry", "training", "share_data"):
            if k in priv and f"{k}={priv[k]}" not in details:
                details.append(f"{k}={priv[k]}")
        telemetry = (
            f"Privacy banner acked ({priv['privacy_banner_acked']})"
            if priv.get("privacy_banner_acked")
            else "Default (not configured locally)"
        )
        return _privacy_pack(
            self,
            "account",
            "Check account",
            "Account setting — turn off 'Improve the model' in Grok Data Controls (not readable locally).",
            telemetry,
            "https://grok.com/",
            "Grok Settings",
            details,
        )

    def settings_info(self):
        doc, err = load_toml(self.config_file)
        editable = err is None
        ui = doc.get("ui") if isinstance(doc, dict) and isinstance(doc.get("ui"), dict) else {}
        pmode = ui.get("permission_mode") if isinstance(ui.get("permission_mode"), str) else "ask"
        yolo = bool(ui.get("yolo", False))
        controls = [
            {
                "key": "permission_mode",
                "label": "Permission mode",
                "type": "select",
                "value": pmode,
                "options": ["ask", "always-approve"],
                "warn": ["always-approve"],
            },
            {
                "key": "yolo",
                "label": "YOLO mode (auto-approve all)",
                "type": "bool",
                "value": yolo,
                "warn": [True],
            },
        ]
        return _settings_pack(
            "yolo" if yolo else pmode,
            "Folder trust + tool approval",
            editable=editable,
            controls=controls if editable else [],
        )

    def set_setting(self, key: str, value):
        text = ""
        if self.config_file.is_file():
            text = self.config_file.read_text(encoding="utf-8")
            try:
                tomllib.loads(text)
            except tomllib.TOMLDecodeError as e:
                raise ValueError(f"cannot parse {self.config_file}: {e}") from e
        if key == "permission_mode":
            if value not in ("ask", "always-approve"):
                raise ValueError(f"invalid permission_mode: {value}")
            updated = _set_toml_section_key(text, "ui", "permission_mode", toml_basic(value))
        elif key == "yolo":
            if not isinstance(value, bool):
                raise ValueError("yolo must be boolean")
            updated = _set_toml_section_key(text, "ui", "yolo", "true" if value else "false")
        else:
            raise ValueError(f"unknown Grok setting: {key}")
        self.backups.write_text(self.config_file, updated)
        return 1

    def config_paths(self) -> list[Path]:
        return [self.home / ".grok", self.home / ".grokbot"]

    def _install_plan(self):
        return _cli_install_plan(
            self,
            "grok",
            self.home / ".grok",
            proc_running(("grok", "Grok Bot")),
            native_roots=((".local", "bin"), (".grok", "bin"), (".grok", "downloads")),
            can_auto_install=False,
            no_install_note="Install Grok CLI from xAI / Grok docs (private installer).",
        )

    def install_info(self):
        return self._install_plan()[0]

    def install(self):
        pack, install_argv, _, _, _ = self._install_plan()
        return _exec_cli_install(self, pack, install_argv)

    def uninstall(self):
        pack, _, uninst_argv, native_paths, native_roots = self._install_plan()
        return _exec_cli_uninstall(self, pack, uninst_argv, native_paths, native_roots)


class AntigravityTool:
    id = "antigravity"
    name = "Antigravity"
    _cli_name = "agy"

    def __init__(self, home: Path, backups: Backups):
        self.home = home
        self.backups = backups
        self.settings_file = home / ".gemini" / "antigravity-cli" / "settings.json"
        self.shared_config = home / ".gemini" / "config" / "config.json"
        self.projects_dir = home / ".gemini" / "config" / "projects"
        self.known_files: set[str] = set()
        self.known_paths: set[str] = set()

    def _perm_rules_from(self, path: Path, scope: str):
        data, err = load_json(path)
        rules = {}
        if isinstance(data, dict) and isinstance(data.get("permissions"), dict):
            perms = data["permissions"]
            for kind in ANTIGRAVITY_KINDS:
                items = rule_list(perms.get(kind))
                if items:
                    rules[kind] = items
        if path.is_file() and err is None and rules:
            self.known_files.add(str(path))
        if not rules and err is None:
            return None
        return file_entry(path, scope, rules, err, set(rules) if err is None else set())

    def _project_resources(self):
        """Return {folder_path: [file_entry, ...]} from ~/.gemini/config/projects/*.json."""
        out = {}
        warnings = []
        if not self.projects_dir.is_dir():
            return out, warnings
        for f in sorted(self.projects_dir.glob("*.json")):
            data, err = load_json(f)
            if err:
                warnings.append(f"Cannot parse {f.name}: {err}")
                continue
            if not isinstance(data, dict):
                continue
            label = str(data.get("name") or f.stem)
            entry = self._perm_rules_from(f, f"project ({label})")
            pr = data.get("projectResources")
            resources = pr.get("resources") if isinstance(pr, dict) else None
            if not isinstance(resources, list):
                continue
            for item in resources:
                if not isinstance(item, dict):
                    continue
                uri = item.get("folderUri")
                if not isinstance(uri, str) and isinstance(item.get("gitFolder"), dict):
                    uri = item["gitFolder"].get("folderUri")
                if not isinstance(uri, str) or not uri.startswith("file://"):
                    continue
                path = unquote(urlparse(uri).path)
                if path:
                    bucket = out.setdefault(path, [])
                    if entry and entry not in bucket:
                        bucket.append(entry)
        return out, warnings

    def scan(self):
        self.known_files = set()
        self.known_paths = set()
        settings, err = load_json(self.settings_file)
        trusted_raw = settings.get("trustedWorkspaces") if isinstance(settings, dict) else None
        res_map, proj_warnings = self._project_resources()

        projects = []
        seen = set()
        if isinstance(trusted_raw, list):
            for path in trusted_raw:
                if not isinstance(path, str) or path in seen:
                    continue
                seen.add(path)
                self.known_paths.add(path)
                p = Path(path)
                projects.append({
                    "path": path,
                    "exists": p.is_dir(),
                    "trusted": True,
                    "trustLabel": "trusted",
                    "wide": is_wide(path, self.home),
                    "source": "record",
                    "forgettable": True,
                    "legacy": [],
                    "files": list(res_map.get(path, [])),
                })

        for path, files in res_map.items():
            if path in seen:
                continue
            seen.add(path)
            self.known_paths.add(path)
            p = Path(path)
            projects.append({
                "path": path,
                "exists": p.is_dir(),
                "trusted": None,
                "trustLabel": "no trust record",
                "wide": is_wide(path, self.home),
                "source": "project",
                "forgettable": False,
                "legacy": [],
                "files": list(files),
            })

        globals_ = []
        for f, scope in ((self.settings_file, "user"), (self.shared_config, "shared")):
            if f.is_file():
                entry = self._perm_rules_from(f, scope)
                if entry:
                    globals_.append(entry)

        agent_mode = None
        tool_perm = None
        sandbox = None
        non_ws = None
        if isinstance(settings, dict):
            if isinstance(settings.get("agentMode"), str):
                agent_mode = settings["agentMode"]
            if isinstance(settings.get("toolPermission"), str):
                tool_perm = settings["toolPermission"]
            if isinstance(settings.get("enableTerminalSandbox"), bool):
                sandbox = settings["enableTerminalSandbox"]
            if isinstance(settings.get("allowNonWorkspaceAccess"), bool):
                non_ws = settings["allowNonWorkspaceAccess"]

        running = proc_running(("agy", "antigravity", "antigravity-cli", "Antigravity"))
        warnings = list(proj_warnings)
        if err:
            warnings.append(f"Cannot parse {self.settings_file.name}: {err}")
        if tool_perm == "always-proceed":
            warnings.append("Antigravity toolPermission is always-proceed (~/.gemini/antigravity-cli/settings.json). Commands, web requests, and MCP tools run without asking unless an ask or deny rule matches.")
        if non_ws is True:
            warnings.append("Antigravity allowNonWorkspaceAccess is on (~/.gemini/antigravity-cli/settings.json). The agent can read and edit files outside workspace folders.")
        wide = [p["path"] for p in projects if p["wide"] and p["trusted"]]
        if wide:
            warnings.append("Antigravity trusts a wide folder (" + ", ".join(wide) + "). Trust covers that folder and everything inside it.")
        if running:
            warnings.append("Antigravity is running and may rewrite ~/.gemini/antigravity-cli/settings.json. Close active sessions before editing trust or rules.")

        bits = []
        if agent_mode is not None:
            bits.append("mode " + (agent_mode or "default"))
        if tool_perm is not None:
            bits.append(f"tools {tool_perm}")
        if sandbox is not None:
            bits.append("sandbox " + ("on" if sandbox else "off"))
        if non_ws is True:
            bits.append("non-workspace access on")
        return ClaudeTool._pack(self, projects, globals_, warnings, str(self.settings_file), running, " · ".join(bits) or None)

    def _load_settings(self):
        data, err = load_json(self.settings_file)
        if err:
            raise ValueError(f"cannot parse {self.settings_file}: {err}")
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ValueError("settings.json is not an object")
        return data

    def untrust(self, path):
        if path not in self.known_paths:
            raise PermissionError("path not in last scan")
        return self.forget([path])

    def forget(self, paths):
        targets = [p for p in paths if p in self.known_paths]
        if not targets:
            return 0
        data = self._load_settings()
        tw = data.get("trustedWorkspaces")
        if not isinstance(tw, list):
            return 0
        drop = set(targets)
        kept = [p for p in tw if p not in drop]
        removed = len({p for p in tw if p in drop})
        if removed:
            if kept:
                data["trustedWorkspaces"] = kept
            else:
                data.pop("trustedWorkspaces", None)
            self.backups.write_json(self.settings_file, data, 0o600)
        return removed

    def missing(self):
        data, err = load_json(self.settings_file)
        if err or not isinstance(data, dict):
            return []
        tw = data.get("trustedWorkspaces")
        if not isinstance(tw, list):
            return []
        seen = set()
        out = []
        for p in tw:
            if isinstance(p, str) and p not in seen:
                seen.add(p)
                if not Path(p).is_dir():
                    out.append(p)
        return out

    def remove_rule(self, file, kind, rule):
        if file not in self.known_files:
            raise PermissionError("file not in last scan")
        if kind not in ANTIGRAVITY_KINDS:
            raise ValueError("bad kind")
        f = Path(file)
        data, err = load_json(f)
        if err or not isinstance(data, dict):
            raise ValueError(f"cannot parse {file}: {err}")
        perms = data.get("permissions")
        if not isinstance(perms, dict) or not isinstance(perms.get(kind), list) or rule not in perms[kind]:
            raise KeyError(rule)
        perms[kind].remove(rule)
        if not perms[kind]:
            perms.pop(kind, None)
        if not perms:
            data.pop("permissions", None)
        self.backups.write_json(f, data, 0o600 if f == self.settings_file else None)
        return 1

    def usage(self):
        cli = _find_cli("agy", self.home)
        if not cli:
            return _usage_pack(self, "unavailable", "agy usage", note="agy CLI not found.")
        try:
            proc = subprocess.run(_cmd_args([cli, "usage"]), capture_output=True, text=True, timeout=15, **_SUBPROC_KW)
        except (OSError, subprocess.TimeoutExpired) as e:
            return _usage_pack(self, "unavailable", "agy usage", note=f"Failed to run agy usage: {e}")
        raw = ANSI_RE.sub("", (proc.stdout or "") + "\n" + (proc.stderr or ""))
        line_re = re.compile(r"^(.+?)\s+(Weekly|Five Hour)\s+Limit Remaining\s+(\d+)%\s+(.+)$")
        limits = []
        for chunk in re.split(r"[\r\n]+", raw):
            line = chunk.strip()
            m = line_re.match(line)
            if not m:
                continue
            group_name, window_name, rem_str, reset_raw = m.groups()
            rem = float(rem_str)
            win = "7-day" if window_name == "Weekly" else "5-hour"
            raw_res = reset_raw.strip()
            if raw_res.startswith("1970-01-01"):
                reset_str = "not started"
            else:
                ts, local_fmt = _fmt_iso(raw_res)
                reset_str = local_fmt if ts is not None else raw_res
            limits.append(_limit_item(f"{group_name.strip()} · {win}", 100.0 - rem, reset_str))
        if proc.returncode != 0 and not limits:
            err = raw.strip().splitlines()[-1] if raw.strip() else f"exit {proc.returncode}"
            return _usage_pack(self, "unavailable", "agy usage", note=err)
        if not limits:
            return _usage_pack(self, "unavailable", "agy usage", note="No quota lines returned by agy usage.")
        return _usage_pack(self, "ok", "live (agy usage)", updated_at=time.strftime("%Y-%m-%d %H:%M"), limits=limits)

    def version_info(self):
        cli = _find_cli("agy", self.home)
        if not cli:
            return _version_pack(self, None, None, False, "agy", can_update=False, note="agy CLI not found.")
        installed, ierr = _run_cli_version(cli)
        status_file = self.home / ".gemini" / "antigravity-cli" / "updater" / "update_status.json"
        latest = None
        avail = False
        note = ierr if not installed else None
        data, err = load_json(status_file)
        if isinstance(data, dict):
            msg = str(data.get("message") or "")
            if "already on the latest" in msg.lower():
                latest = installed
                avail = False
                note = msg
            else:
                for key in ("latestVersion", "version", "message"):
                    val = data.get(key)
                    if isinstance(val, str):
                        cand, _ = _parse_semver(val)
                        if cand:
                            latest = cand
                            avail = _version_lt(installed, cand)
                            break
                if msg and not note:
                    note = msg
        elif err:
            note = f"Cannot parse update_status.json: {err}"
        else:
            note = note or "Run agy update to check/install updates."
        return _version_pack(self, installed, latest, avail, "agy updater", note=note, update_cmd="agy update")

    def update(self):
        cli = _find_cli("agy", self.home)
        if not cli:
            raise FileNotFoundError("agy CLI not found")
        return _run_update_cmd(self, [cli, "update"])

    def privacy(self):
        details = []
        telem_vals = []
        for f in (self.settings_file, self.shared_config):
            data, _ = load_json(f)
            if not isinstance(data, dict):
                continue
            for k in ("telemetry", "usageStatisticsEnabled", "privacy"):
                if k in data:
                    val = data[k]
                    details.append(f"{f.name}: {k}={json.dumps(val, ensure_ascii=False)}")
                    telem_vals.append(f"{k}={json.dumps(val, ensure_ascii=False)}")
        telemetry = ", ".join(telem_vals) if telem_vals else "Managed by account / CLI defaults"
        return _privacy_pack(
            self,
            "account",
            "Check account",
            "Managed by Google account / workspace policy (not stored in local CLI config).",
            telemetry,
            "https://myactivity.google.com/",
            "Google Privacy",
            details,
        )

    def settings_info(self):
        data, err = load_json(self.settings_file)
        editable = err is None and (data is None or isinstance(data, dict))
        cfg = data if isinstance(data, dict) else {}
        tool_perm = cfg.get("toolPermission") if isinstance(cfg.get("toolPermission"), str) else "ask"
        sb_on = cfg.get("enableTerminalSandbox") is not False
        non_ws = bool(cfg.get("allowNonWorkspaceAccess", False))
        controls = [
            {
                "key": "toolPermission",
                "label": "Tool permission",
                "type": "select",
                "value": tool_perm,
                "options": ["ask", "always-proceed"],
                "warn": ["always-proceed"],
            },
            {
                "key": "enableTerminalSandbox",
                "label": "Terminal sandbox",
                "type": "bool",
                "value": sb_on,
                "warn": [False],
            },
            {
                "key": "allowNonWorkspaceAccess",
                "label": "Allow non-workspace access",
                "type": "bool",
                "value": non_ws,
                "warn": [True],
            },
        ]
        return _settings_pack(
            tool_perm,
            "sandbox on" if sb_on else "sandbox off",
            editable=editable,
            controls=controls if editable else [],
            add_rule_kinds=ANTIGRAVITY_KINDS if editable else [],
            rule_placeholder="e.g. Bash(git status)",
        )

    def set_setting(self, key: str, value):
        if self.settings_file.is_file():
            data, err = load_json(self.settings_file)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {err}")
        else:
            data = {}
        if key == "toolPermission":
            if value not in ("ask", "always-proceed"):
                raise ValueError(f"invalid toolPermission: {value}")
            if value == "ask":
                data.pop("toolPermission", None)
            else:
                data["toolPermission"] = value
        elif key == "enableTerminalSandbox":
            if not isinstance(value, bool):
                raise ValueError("enableTerminalSandbox must be boolean")
            data["enableTerminalSandbox"] = value
        elif key == "allowNonWorkspaceAccess":
            if not isinstance(value, bool):
                raise ValueError("allowNonWorkspaceAccess must be boolean")
            if value:
                data["allowNonWorkspaceAccess"] = True
            else:
                data.pop("allowNonWorkspaceAccess", None)
        else:
            raise ValueError(f"unknown Antigravity setting: {key}")
        self.backups.write_json(self.settings_file, data, 0o600)
        return 1

    def add_rule(self, kind: str, rule: str):
        if kind not in ANTIGRAVITY_KINDS:
            raise ValueError("bad kind")
        rule = str(rule or "").strip()
        if not rule:
            raise ValueError("rule cannot be empty")
        if self.settings_file.is_file():
            data, err = load_json(self.settings_file)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {err}")
        else:
            data = {}
        perms = data.setdefault("permissions", {})
        if not isinstance(perms, dict):
            raise ValueError("permissions is not an object")
        items = perms.setdefault(kind, [])
        if not isinstance(items, list):
            raise ValueError(f"permissions.{kind} is not a list")
        if rule not in items:
            items.append(rule)
        self.backups.write_json(self.settings_file, data, 0o600)
        return 1

    def config_paths(self) -> list[Path]:
        return [self.home / ".gemini" / "antigravity-cli"]

    def _install_plan(self):
        return _cli_install_plan(
            self,
            "agy",
            self.home / ".gemini" / "antigravity-cli",
            proc_running(("agy", "antigravity", "antigravity-cli", "Antigravity")),
            native_roots=((".local", "bin"), (".gemini", "antigravity-cli", "bin")),
            can_auto_install=False,
            no_install_note="Install Antigravity CLI from Google Antigravity.",
        )

    def install_info(self):
        return self._install_plan()[0]

    def install(self):
        pack, install_argv, _, _, _ = self._install_plan()
        return _exec_cli_install(self, pack, install_argv)

    def uninstall(self):
        pack, _, uninst_argv, native_paths, native_roots = self._install_plan()
        return _exec_cli_uninstall(self, pack, uninst_argv, native_paths, native_roots)


class CodexTool:
    id = "codex"
    name = "GPT (Codex)"
    _cli_name = "codex"

    def __init__(self, home: Path, backups: Backups):
        self.home = home
        self.backups = backups
        self.config_file = home / ".codex" / "config.toml"
        self.known_files: set[str] = set()
        self.known_paths: set[str] = set()

    def scan(self):
        self.known_files = set()
        self.known_paths = set()
        doc, err = load_toml(self.config_file)
        projects = []
        raw_projects = {}
        if isinstance(doc, dict) and isinstance(doc.get("projects"), dict):
            raw_projects = doc["projects"]
        for path, entry in raw_projects.items():
            entry = entry if isinstance(entry, dict) else {}
            level = entry.get("trust_level")
            trusted = level == "trusted"
            self.known_paths.add(str(path))
            p = Path(path)
            projects.append({
                "path": str(path),
                "exists": p.is_dir(),
                "trusted": trusted if isinstance(level, str) else None,
                "trustLabel": level if isinstance(level, str) else "no trust level",
                "wide": is_wide(str(path), self.home),
                "source": "record",
                "forgettable": True,
                "legacy": [],
                "files": [],
            })
        if self.config_file.is_file() and err is None:
            self.known_files.add(str(self.config_file))
        running = proc_running(("codex", "ChatGPT"))
        warnings = []
        if err:
            warnings.append(f"Cannot parse {self.config_file.name}: {err}")
        wide = [p["path"] for p in projects if p["wide"] and p["trusted"]]
        if wide:
            shown = ", ".join(wide[:3]) + (f" and {len(wide) - 3} more" if len(wide) > 3 else "")
            warnings.append("Codex trusts a wide folder (" + shown + "). ChatGPT.app writes this same ~/.codex/config.toml.")
        if running:
            warnings.append("Codex or ChatGPT is running and may rewrite ~/.codex/config.toml. Close it before changing trust.")
        return ClaudeTool._pack(self, projects, [], warnings, str(self.config_file), running, None)

    def untrust(self, path):
        # Deleting the project table is what makes ChatGPT ask again.
        return self.forget([path])

    def forget(self, paths):
        if not self.config_file.is_file():
            return 0
        text = self.config_file.read_text(encoding="utf-8")
        try:
            tomllib.loads(text)
        except tomllib.TOMLDecodeError as e:
            raise ValueError(f"cannot parse {self.config_file}: {e}") from e
        n = 0
        missed = []
        for path in paths:
            if path not in self.known_paths:
                continue
            updated = _drop_table_text(text, "projects", path, {"trust_level"})
            if updated is None:
                missed.append(path)
                continue
            text = updated
            n += 1
        if missed:
            raise KeyError(missed[0])
        if n:
            self.backups.write_text(self.config_file, text)
        return n

    def missing(self):
        doc, err = load_toml(self.config_file)
        if err or not isinstance(doc, dict):
            return []
        projects = doc.get("projects") or {}
        return [p for p in projects if isinstance(p, str) and not Path(p).is_dir()]

    def remove_rule(self, file, kind, rule):
        raise ValueError("Codex folder entries have no separate rule list")

    def usage(self):
        sessions_root = self.home / ".codex" / "sessions"
        if not sessions_root.is_dir():
            return _usage_pack(self, "unavailable", "Codex session log", note="No ~/.codex/sessions directory.")
        files = sorted(sessions_root.glob("*/*/*/*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
        for f in files[:10]:
            try:
                lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for ln in reversed(lines):
                if "rate_limits" not in ln:
                    continue
                try:
                    obj = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                payload = obj.get("payload", obj) if isinstance(obj, dict) else {}
                rl = payload.get("rate_limits") if isinstance(payload, dict) else None
                if not isinstance(rl, dict):
                    continue
                now = time.time()
                limits = []
                any_stale = False
                for slot in ("primary", "secondary"):
                    blk = rl.get(slot)
                    if not isinstance(blk, dict) or blk.get("used_percent") is None:
                        continue
                    label = _window_label(blk.get("window_minutes"))
                    pct = float(blk["used_percent"])
                    res_ts = blk.get("resets_at")
                    res_str = _fmt_epoch(res_ts)
                    if isinstance(res_ts, (int, float)) and res_ts <= now:
                        any_stale = True
                        limits.append(_limit_item(label, 0.0, f"window reset (was {pct:.0f}%)", reset=True))
                    else:
                        limits.append(_limit_item(label, pct, res_str))
                _, updated_at = _fmt_iso(obj.get("timestamp"), with_year=True)
                plan = rl.get("plan_type")
                status = "stale" if any_stale else "ok"
                note = "One or more windows have reset since the last Codex session." if any_stale else None
                return _usage_pack(self, status, "Codex session log", plan=plan, updated_at=updated_at, note=note, limits=limits)
        return _usage_pack(self, "unavailable", "Codex session log", note="No rate_limits recorded in recent sessions.")

    def version_info(self):
        cli = _find_cli("codex", self.home)
        if not cli:
            return _version_pack(self, None, None, False, "codex", can_update=False, note="codex CLI not found.")
        installed, ierr = _run_cli_version(cli)
        latest, lerr = _fetch_npm_latest("@openai/codex")
        avail = _version_lt(installed, latest)
        note = f"Check failed: {lerr}" if lerr else (ierr if not installed else None)
        return _version_pack(self, installed, latest, avail, "npm (@openai/codex)", note=note, update_cmd="codex update")

    def update(self):
        cli = _find_cli("codex", self.home)
        if not cli:
            raise FileNotFoundError("codex CLI not found")
        return _run_update_cmd(self, [cli, "update"])

    def privacy(self):
        doc, terr = load_toml(self.config_file)
        analytics = doc.get("analytics") if isinstance(doc, dict) and isinstance(doc.get("analytics"), dict) else {}
        feedback = doc.get("feedback") if isinstance(doc, dict) and isinstance(doc.get("feedback"), dict) else {}
        analytics_off = analytics.get("enabled") is False
        feedback_off = feedback.get("enabled") is False
        details = []
        if "enabled" in analytics:
            details.append(f"analytics.enabled={analytics['enabled']}")
        if "enabled" in feedback:
            details.append(f"feedback.enabled={feedback['enabled']}")
        status = "account" if analytics_off else "telemetry"
        label = "Check account" if analytics_off else "Telemetry on"
        telemetry_bits = []
        telemetry_bits.append(
            "Analytics off" if analytics_off else "Analytics enabled (default — set [analytics] enabled = false in config.toml)"
        )
        if feedback_off:
            telemetry_bits.append("feedback off")
        can_disable = (not analytics_off) and (terr is None)
        disable_hint = "Sets [analytics] enabled = false in ~/.codex/config.toml (backed up first)." if can_disable else None
        return _privacy_pack(
            self,
            status,
            label,
            "Account setting — turn off 'Improve the model for everyone' in ChatGPT Data Controls (API/Enterprise opt-out by default).",
            "; ".join(telemetry_bits),
            "https://chatgpt.com/#settings/DataControls",
            "ChatGPT Privacy",
            details,
            can_disable,
            disable_hint,
        )

    def disable_telemetry(self):
        text = ""
        if self.config_file.is_file():
            text = self.config_file.read_text(encoding="utf-8")
            try:
                tomllib.loads(text)
            except tomllib.TOMLDecodeError as e:
                raise ValueError(f"cannot parse {self.config_file}: {e}") from e
        updated = _set_toml_section_key(text, "analytics", "enabled", "false")
        self.backups.write_text(self.config_file, updated)
        return 1

    def settings_info(self):
        doc, err = load_toml(self.config_file)
        editable = err is None
        cfg = doc if isinstance(doc, dict) else {}
        apol = cfg.get("approval_policy") if isinstance(cfg.get("approval_policy"), str) else "on-request"
        smode = cfg.get("sandbox_mode") if isinstance(cfg.get("sandbox_mode"), str) else "workspace-write"
        analytics = cfg.get("analytics") if isinstance(cfg.get("analytics"), dict) else {}
        a_on = analytics.get("enabled") is not False
        controls = [
            {
                "key": "approval_policy",
                "label": "Approval policy",
                "type": "select",
                "value": apol,
                "options": ["untrusted", "on-failure", "on-request", "never"],
                "warn": ["never"],
            },
            {
                "key": "sandbox_mode",
                "label": "Sandbox mode",
                "type": "select",
                "value": smode,
                "options": ["read-only", "workspace-write", "danger-full-access"],
                "warn": ["danger-full-access"],
            },
            {
                "key": "analytics",
                "label": "Analytics enabled",
                "type": "bool",
                "value": a_on,
                "warn": [True],
            },
        ]
        return _settings_pack(apol, smode, editable=editable, controls=controls if editable else [])

    def set_setting(self, key: str, value):
        text = ""
        if self.config_file.is_file():
            text = self.config_file.read_text(encoding="utf-8")
            try:
                tomllib.loads(text)
            except tomllib.TOMLDecodeError as e:
                raise ValueError(f"cannot parse {self.config_file}: {e}") from e
        if key == "approval_policy":
            if value not in ("untrusted", "on-failure", "on-request", "never"):
                raise ValueError(f"invalid approval_policy: {value}")
            updated = _set_toml_top_key(text, "approval_policy", toml_basic(value))
        elif key == "sandbox_mode":
            if value not in ("read-only", "workspace-write", "danger-full-access"):
                raise ValueError(f"invalid sandbox_mode: {value}")
            updated = _set_toml_top_key(text, "sandbox_mode", toml_basic(value))
        elif key == "analytics":
            if not isinstance(value, bool):
                raise ValueError("analytics must be boolean")
            updated = _set_toml_section_key(text, "analytics", "enabled", "true" if value else "false")
        else:
            raise ValueError(f"unknown Codex setting: {key}")
        self.backups.write_text(self.config_file, updated)
        return 1

    def config_paths(self) -> list[Path]:
        return [self.home / ".codex"]

    def _install_plan(self):
        return _cli_install_plan(
            self,
            "codex",
            self.home / ".codex",
            proc_running(("codex", "ChatGPT")),
            npm_pkg="@openai/codex",
            brew_cask="codex",
            brew_formula="codex",
            native_roots=((".local", "bin"), (".codex", "bin")),
            install_order=("npm", "brew-cask"),
        )

    def install_info(self):
        return self._install_plan()[0]

    def install(self):
        pack, install_argv, _, _, _ = self._install_plan()
        return _exec_cli_install(self, pack, install_argv)

    def uninstall(self):
        pack, _, uninst_argv, native_paths, native_roots = self._install_plan()
        return _exec_cli_uninstall(self, pack, uninst_argv, native_paths, native_roots)


class OpenCodeTool:
    id = "opencode"
    name = "OpenCode"
    _cli_name = "opencode"

    def __init__(self, home: Path, backups: Backups):
        self.home = home
        self.backups = backups
        self.config_json = home / ".config" / "opencode" / "opencode.json"
        self.config_jsonc = home / ".config" / "opencode" / "opencode.jsonc"
        self.db_file = home / ".local" / "share" / "opencode" / "opencode.db"
        if sys.platform == "win32" and not self.db_file.is_file():
            for cand in (
                home / "AppData" / "Local" / "opencode" / "opencode.db",
                home / "AppData" / "Roaming" / "opencode" / "opencode.db",
            ):
                if cand.is_file():
                    self.db_file = cand
                    break
        self.known_files: set[str] = set()
        self.known_paths: set[str] = set()

    def _extract_rules(self, data: dict):
        rules = {}
        perm = data.get("permission")
        if isinstance(perm, str) and perm in OPENCODE_KINDS:
            rules.setdefault(perm, []).append("*")
        elif isinstance(perm, dict):
            for tool_name, val in perm.items():
                if isinstance(val, str) and val in OPENCODE_KINDS:
                    rules.setdefault(val, []).append(str(tool_name))
                elif isinstance(val, dict):
                    for pat, act in val.items():
                        if isinstance(act, str) and act in OPENCODE_KINDS:
                            rules.setdefault(act, []).append(f"{tool_name}: {pat}")
        tools = data.get("tools")
        if isinstance(tools, dict):
            enabled = [str(k) for k, v in tools.items() if v is True]
            disabled = [str(k) for k, v in tools.items() if v is False]
            if enabled:
                rules["tools.enabled"] = enabled
            if disabled:
                rules["tools.disabled"] = disabled
        return rules

    def _config_entry(self, path: Path, scope: str, editable: bool):
        data, err = (load_json(path) if path.suffix == ".json" else load_jsonc(path))
        rules = self._extract_rules(data) if isinstance(data, dict) else {}
        if editable and path.is_file() and err is None and any(k in rules for k in OPENCODE_KINDS):
            self.known_files.add(str(path))
        if not rules and err is None:
            return None
        edit_kinds = (set(OPENCODE_KINDS) & set(rules)) if (editable and err is None) else set()
        return file_entry(path, scope, rules, err, edit_kinds)

    def _read_db(self):
        registered = {}
        session_dirs = []
        db_perms = {}
        db_err = None
        if not self.db_file.is_file():
            return registered, session_dirs, db_perms, None
        conn = None
        try:
            conn = _sqlite_ro(self.db_file, timeout=2.0)
            cur = conn.cursor()
            proj_rows = cur.execute("SELECT id, worktree, sandboxes FROM project").fetchall()
            proj_by_id = {}
            for pid, worktree, sandboxes_raw in proj_rows:
                proj_by_id[pid] = worktree
                if pid == "global" or not isinstance(worktree, str) or not worktree:
                    continue
                registered.setdefault(worktree, set()).add(pid)
                try:
                    sb = json.loads(sandboxes_raw or "[]")
                    if isinstance(sb, list):
                        for item in sb:
                            if isinstance(item, str) and item:
                                registered.setdefault(item, set()).add(pid)
                except json.JSONDecodeError:
                    pass
            try:
                for pid, directory in cur.execute("SELECT project_id, directory FROM project_directory").fetchall():
                    if isinstance(directory, str) and directory:
                        registered.setdefault(directory, set()).add(pid)
            except sqlite3.Error:
                pass
            try:
                for (directory,) in cur.execute("SELECT DISTINCT directory FROM session WHERE directory IS NOT NULL").fetchall():
                    if isinstance(directory, str) and directory and directory not in session_dirs:
                        session_dirs.append(directory)
            except sqlite3.Error:
                pass
            try:
                for pid, action, resource in cur.execute("SELECT project_id, action, resource FROM permission").fetchall():
                    if isinstance(action, str) and isinstance(resource, str):
                        db_perms.setdefault(pid, {}).setdefault(action, []).append(resource)
            except sqlite3.Error:
                pass
        except sqlite3.Error as e:
            db_err = str(e)
        finally:
            if conn is not None:
                conn.close()
        return registered, session_dirs, db_perms, db_err

    def _project_files(self, path: str, proj_ids: set[str], db_perms: dict):
        files = []
        p = Path(path)
        if p.is_dir():
            for fname, editable in (("opencode.json", True), ("opencode.jsonc", False)):
                f = p / fname
                if f.is_file():
                    entry = self._config_entry(f, "project", editable)
                    if entry:
                        files.append(entry)
        combined = {}
        for pid in sorted(proj_ids):
            for kind, items in (db_perms.get(pid) or {}).items():
                combined.setdefault(kind, []).extend(items)
        if combined:
            files.append(file_entry(self.db_file, "db", combined, None, set()))
        return files

    def scan(self):
        self.known_files = set()
        self.known_paths = set()
        registered, session_dirs, db_perms, db_err = self._read_db()
        projects = []
        seen = set()
        for path, pids in registered.items():
            seen.add(path)
            self.known_paths.add(path)
            p = Path(path)
            projects.append({
                "path": path,
                "exists": p.is_dir(),
                "trusted": True,
                "trustLabel": "registered",
                "wide": is_wide(path, self.home),
                "source": "record",
                "forgettable": True,
                "legacy": [],
                "files": self._project_files(path, pids, db_perms),
            })
        for path in session_dirs:
            if path in seen:
                continue
            seen.add(path)
            self.known_paths.add(path)
            p = Path(path)
            projects.append({
                "path": path,
                "exists": p.is_dir(),
                "trusted": None,
                "trustLabel": "session history",
                "wide": is_wide(path, self.home),
                "source": "session",
                "forgettable": not p.is_dir(),
                "legacy": [],
                "files": self._project_files(path, set(), db_perms),
            })

        globals_ = []
        model_name = None
        global_allow_all = False
        for f, scope, editable in ((self.config_json, "user", True), (self.config_jsonc, "user (jsonc)", False)):
            if f.is_file():
                entry = self._config_entry(f, scope, editable)
                if entry:
                    globals_.append(entry)
                cfg, _ = (load_json(f) if editable else load_jsonc(f))
                if isinstance(cfg, dict):
                    if model_name is None and isinstance(cfg.get("model"), str):
                        model_name = cfg["model"]
                    perm = cfg.get("permission")
                    if perm == "allow" or (isinstance(perm, dict) and perm.get("*") == "allow"):
                        global_allow_all = True
        if db_perms.get("global"):
            globals_.append(file_entry(self.db_file, "global (db)", db_perms["global"], None, set()))

        running = proc_running(("opencode",))
        warnings = []
        if db_err:
            warnings.append(f"Cannot read {self.db_file.name}: {db_err}")
        if global_allow_all:
            warnings.append("OpenCode global permission allows all actions without prompting.")
        wide = [p["path"] for p in projects if p["wide"] and p["trusted"]]
        if wide:
            warnings.append("OpenCode has a wide folder registered (" + ", ".join(wide) + ").")
        if running:
            warnings.append("OpenCode is running and may lock or update opencode.db.")
        mode_text = f"model {model_name}" if model_name else None
        return ClaudeTool._pack(self, projects, globals_, warnings, str(self.config_json), running, mode_text)

    def untrust(self, path):
        if path not in self.known_paths:
            raise PermissionError("path not in last scan")
        return self.forget([path])

    def _fetch_dicts(self, cur, sql, params=()):
        rows = cur.execute(sql, params).fetchall()
        if not rows or not cur.description:
            return []
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, r)) for r in rows]

    def forget(self, paths):
        targets = [p for p in paths if p in self.known_paths]
        if not targets or not self.db_file.is_file():
            return 0
        removed_snapshot = {
            "project_directory": [],
            "project": [],
            "session": [],
            "session_related": {},
        }
        conn = sqlite3.connect(str(self.db_file), timeout=5.0)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            cur = conn.cursor()
            touched = set()
            session_tables = (
                "message",
                "part",
                "todo",
                "session_share",
                "session_message",
                "session_input",
                "session_context_epoch",
            )
            for path in targets:
                try:
                    pd_rows = self._fetch_dicts(cur, "SELECT * FROM project_directory WHERE directory = ?", (path,))
                    if pd_rows:
                        removed_snapshot["project_directory"].extend(pd_rows)
                        cur.execute("DELETE FROM project_directory WHERE directory = ?", (path,))
                        touched.add(path)
                except sqlite3.Error:
                    pass

                if not Path(path).is_dir():
                    try:
                        srows = self._fetch_dicts(cur, "SELECT * FROM session WHERE directory = ?", (path,))
                        if srows:
                            removed_snapshot["session"].extend(srows)
                            sids = [r["id"] for r in srows if r.get("id")]
                            if sids:
                                ph = ",".join("?" * len(sids))
                                for tbl in session_tables:
                                    try:
                                        rel = self._fetch_dicts(cur, f"SELECT * FROM {tbl} WHERE session_id IN ({ph})", sids)
                                        if rel:
                                            removed_snapshot["session_related"].setdefault(tbl, []).extend(rel)
                                    except sqlite3.Error:
                                        pass
                            cur.execute("DELETE FROM session WHERE directory = ?", (path,))
                            touched.add(path)
                    except sqlite3.Error:
                        pass

                prows = self._fetch_dicts(cur, "SELECT * FROM project WHERE id != 'global' AND worktree = ?", (path,))
                for prow in prows:
                    pid = prow.get("id")
                    sess_n = cur.execute("SELECT COUNT(*) FROM session WHERE project_id = ? OR directory = ?", (pid, path)).fetchone()[0]
                    if sess_n == 0:
                        removed_snapshot["project"].append(prow)
                        cur.execute("DELETE FROM project WHERE id = ?", (pid,))
                        touched.add(path)

            if touched:
                stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 10**6:06d}"
                self.backups.write_json(self.backups.root / f"opencode_db_removed.{stamp}.json", removed_snapshot)
                conn.commit()
            return len(touched)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def missing(self):
        registered, session_dirs, _, _ = self._read_db()
        paths = list(registered.keys())
        for p in session_dirs:
            if p not in paths:
                paths.append(p)
        return [p for p in paths if not Path(p).is_dir()]

    def remove_rule(self, file, kind, rule):
        if file not in self.known_files:
            raise PermissionError("file not in last scan")
        if kind not in OPENCODE_KINDS:
            raise ValueError("bad kind")
        f = Path(file)
        data, err = load_json(f)
        if err or not isinstance(data, dict):
            raise ValueError(f"cannot parse {file}: {err}")
        perm = data.get("permission")
        if rule == "*" and perm == kind:
            data.pop("permission", None)
        elif isinstance(perm, dict):
            if ": " in rule:
                tool_name, pat = rule.split(": ", 1)
                sub = perm.get(tool_name)
                if not isinstance(sub, dict) or sub.get(pat) != kind:
                    raise KeyError(rule)
                sub.pop(pat, None)
                if not sub:
                    perm.pop(tool_name, None)
            else:
                if perm.get(rule) != kind:
                    raise KeyError(rule)
                perm.pop(rule, None)
            if not perm:
                data.pop("permission", None)
        else:
            raise KeyError(rule)
        self.backups.write_json(f, data)
        return 1

    def usage(self):
        cfg = None
        for f, loader in ((self.config_json, load_json), (self.config_jsonc, load_jsonc)):
            if f.is_file():
                d, _ = loader(f)
                if isinstance(d, dict):
                    cfg = d
                    break
        model = cfg.get("model") if isinstance(cfg, dict) and isinstance(cfg.get("model"), str) else None
        prov_map = cfg.get("provider") if isinstance(cfg, dict) and isinstance(cfg.get("provider"), dict) else {}
        is_local = False
        prov_key = model.split("/", 1)[0].lower() if model and "/" in model else ""
        if prov_key in ("omlx", "ollama", "lmstudio", "llama.cpp", "vllm", "local"):
            is_local = True
        for pkey, pval in prov_map.items():
            if str(pkey).lower() in ("omlx", "ollama", "lmstudio", "llama.cpp", "vllm"):
                is_local = True
            if isinstance(pval, dict):
                opts = pval.get("options") if isinstance(pval.get("options"), dict) else {}
                base = str(opts.get("baseURL") or pval.get("baseURL") or "")
                if "127.0.0.1" in base or "localhost" in base:
                    is_local = True

        stats = []
        if model:
            stats.append({"label": "Model", "value": model})
        if self.db_file.is_file():
            conn = None
            try:
                conn = _sqlite_ro(self.db_file, timeout=2.0)
                row = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(cost),0), COALESCE(SUM(tokens_input),0), "
                    "COALESCE(SUM(tokens_output),0), COALESCE(SUM(tokens_cache_read),0), "
                    "COALESCE(SUM(tokens_cache_write),0), MAX(time_updated) FROM session"
                ).fetchone()
                if row:
                    n_sess, cost, t_in, t_out, t_cr, t_cw, max_upd = row
                    total_tok = (t_in or 0) + (t_out or 0) + (t_cr or 0) + (t_cw or 0)
                    stats.append({"label": "Sessions", "value": str(n_sess)})
                    stats.append({"label": "Tokens", "value": _fmt_tokens(total_tok)})
                    stats.append({"label": "Cost", "value": f"${float(cost):.2f}"})
                    updated_at = _fmt_epoch((max_upd or 0) / 1000.0, with_year=True) if max_upd else None
                else:
                    updated_at = None
            except sqlite3.Error:
                updated_at = None
            finally:
                if conn is not None:
                    conn.close()
        else:
            updated_at = None

        status = "local" if is_local else ("ok" if stats else "unavailable")
        note = "Local model — no cloud quota limit." if is_local else (None if stats else "No OpenCode config or session data found.")
        return _usage_pack(self, status, "opencode.db + config", updated_at=updated_at, note=note, stats=stats)

    def version_info(self):
        cli = _find_cli("opencode", self.home)
        if not cli:
            return _version_pack(self, None, None, False, "opencode", can_update=False, note="opencode CLI not found.")
        installed, ierr = _run_cli_version(cli)
        latest, lerr = _fetch_npm_latest("opencode-ai")
        avail = _version_lt(installed, latest)
        note = f"Check failed: {lerr}" if lerr else (ierr if not installed else None)
        return _version_pack(self, installed, latest, avail, "npm (opencode-ai)", note=note, update_cmd="opencode upgrade")

    def update(self):
        cli = _find_cli("opencode", self.home)
        if not cli:
            raise FileNotFoundError("opencode CLI not found")
        return _run_update_cmd(self, [cli, "upgrade"])

    def privacy(self):
        cfg = None
        for f, loader in ((self.config_json, load_json), (self.config_jsonc, load_jsonc)):
            if f.is_file():
                d, _ = loader(f)
                if isinstance(d, dict):
                    cfg = d
                    break
        model = cfg.get("model") if isinstance(cfg, dict) and isinstance(cfg.get("model"), str) else None
        share = cfg.get("share") if isinstance(cfg, dict) and isinstance(cfg.get("share"), str) else None
        autoshare = cfg.get("autoshare") if isinstance(cfg, dict) else None
        prov_map = cfg.get("provider") if isinstance(cfg, dict) and isinstance(cfg.get("provider"), dict) else {}

        is_local = False
        prov_key = model.split("/", 1)[0].lower() if model and "/" in model else ""
        if prov_key in ("omlx", "ollama", "lmstudio", "llama.cpp", "vllm", "local"):
            is_local = True
        for pkey, pval in prov_map.items():
            if str(pkey).lower() in ("omlx", "ollama", "lmstudio", "llama.cpp", "vllm"):
                is_local = True
            if isinstance(pval, dict):
                opts = pval.get("options") if isinstance(pval.get("options"), dict) else {}
                base = str(opts.get("baseURL") or pval.get("baseURL") or "")
                if "127.0.0.1" in base or "localhost" in base:
                    is_local = True

        details = []
        if model:
            details.append(f"model={model}")
        if share is not None:
            details.append(f"share={share}")
        if autoshare is not None:
            details.append(f"autoshare={autoshare}")

        if share == "auto" or autoshare is True:
            status = "sharing"
            label = "Auto-share on"
            training = "Auto-share is enabled — conversations are uploaded automatically."
            telemetry = "share = auto"
        elif is_local:
            status = "private"
            label = "Local only"
            training = f"None — model runs locally ({model or 'localhost'}), no cloud training."
            telemetry = f"share = {share or 'manual'}"
        else:
            status = "account"
            label = "Check provider"
            training = f"Depends on configured cloud provider ({prov_key or 'unknown'})."
            telemetry = f"share = {share or 'manual'}"
        return _privacy_pack(self, status, label, training, telemetry, None, None, details)

    def settings_info(self):
        cfg, jerr = load_json(self.config_json)
        editable = jerr is None and (cfg is None or isinstance(cfg, dict))
        if not isinstance(cfg, dict):
            cfg, _ = load_jsonc(self.config_jsonc)
            cfg = cfg if isinstance(cfg, dict) else {}
        perm = cfg.get("permission")
        share = cfg.get("share") if isinstance(cfg.get("share"), str) else "manual"
        controls = []
        if editable:
            if perm is None or isinstance(perm, str):
                controls.append({
                    "key": "permission",
                    "label": "Global permission default",
                    "type": "select",
                    "value": perm if isinstance(perm, str) else "ask",
                    "options": ["ask", "allow", "deny"],
                    "warn": ["allow"],
                })
            controls.append({
                "key": "share",
                "label": "Session sharing",
                "type": "select",
                "value": share,
                "options": ["manual", "disabled", "auto"],
                "warn": ["auto"],
            })
        msum = perm if isinstance(perm, str) else ("custom" if isinstance(perm, dict) else "ask")
        return _settings_pack(
            msum,
            "Per-tool permission map",
            editable=editable,
            controls=controls,
            add_rule_kinds=OPENCODE_KINDS if editable else [],
            rule_placeholder="e.g. bash or bash: git status",
        )

    def set_setting(self, key: str, value):
        if self.config_json.is_file():
            data, err = load_json(self.config_json)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.config_json}: {err}")
        else:
            data = {}
        if key == "permission":
            if value not in ("ask", "allow", "deny"):
                raise ValueError(f"invalid permission: {value}")
            data["permission"] = value
        elif key == "share":
            if value not in ("manual", "disabled", "auto"):
                raise ValueError(f"invalid share: {value}")
            data["share"] = value
        else:
            raise ValueError(f"unknown OpenCode setting: {key}")
        self.backups.write_json(self.config_json, data)
        return 1

    def add_rule(self, kind: str, rule: str):
        if kind not in OPENCODE_KINDS:
            raise ValueError("bad kind")
        rule = str(rule or "").strip()
        if not rule:
            raise ValueError("rule cannot be empty")
        if self.config_json.is_file():
            data, err = load_json(self.config_json)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.config_json}: {err}")
        else:
            data = {}
        perm = data.get("permission")
        if isinstance(perm, str):
            perm = {"*": perm}
            data["permission"] = perm
        elif not isinstance(perm, dict):
            perm = {}
            data["permission"] = perm
        if ": " in rule:
            tool_name, pat = rule.split(": ", 1)
            sub = perm.get(tool_name)
            if isinstance(sub, str):
                sub = {"*": sub}
                perm[tool_name] = sub
            elif not isinstance(sub, dict):
                sub = {}
                perm[tool_name] = sub
            sub[pat] = kind
        else:
            perm[rule] = kind
        self.backups.write_json(self.config_json, data)
        return 1

    def config_paths(self) -> list[Path]:
        paths = [self.home / ".config" / "opencode"]
        dbp = self.db_file.parent
        if dbp.name.lower() == "opencode" and dbp != paths[0]:
            paths.append(dbp)
        return paths

    def _install_plan(self):
        return _cli_install_plan(
            self,
            "opencode",
            self.home / ".config" / "opencode",
            proc_running(("opencode", "OpenCode")),
            npm_pkg="opencode-ai",
            brew_formula="opencode",
            winget_id="SST.opencode",
            native_roots=((".opencode", "bin"), (".local", "bin")),
            install_order=("npm", "brew", "winget"),
        )

    def install_info(self):
        return self._install_plan()[0]

    def install(self):
        pack, install_argv, _, _, _ = self._install_plan()
        return _exec_cli_install(self, pack, install_argv)

    def uninstall(self):
        pack, _, uninst_argv, native_paths, native_roots = self._install_plan()
        return _exec_cli_uninstall(self, pack, uninst_argv, native_paths, native_roots)


class VSCodeTool:
    id = "vscode"
    name = "VS Code"
    _cli_name = "code"

    def __init__(self, home: Path, backups: Backups):
        self.home = home
        self.backups = backups
        self.shared_db = home / ".vscode-shared" / "sharedStorage" / "state.vscdb"
        if sys.platform == "win32":
            appdata = os.environ.get("APPDATA") if home == Path.home() else None
            self.user_dir = (Path(appdata) / "Code" / "User") if appdata else (home / "AppData" / "Roaming" / "Code" / "User")
        elif sys.platform == "darwin":
            self.user_dir = home / "Library" / "Application Support" / "Code" / "User"
        else:
            self.user_dir = home / ".config" / "Code" / "User"
        self.legacy_db = self.user_dir / "globalStorage" / "state.vscdb"
        self.settings_file = self.user_dir / "settings.json"
        self.agent_host_cfg = self.user_dir / "globalStorage" / "agent-host-config.json"
        self.known_files: set[str] = set()
        self.known_paths: set[str] = set()

    def _db_has_key(self, db: Path, key: str) -> bool:
        if not db.is_file():
            return False
        conn = None
        try:
            conn = _sqlite_ro(db, timeout=2.0)
            row = conn.execute("SELECT 1 FROM ItemTable WHERE key = ?", (key,)).fetchone()
            return row is not None
        except sqlite3.Error:
            return False
        finally:
            if conn is not None:
                conn.close()

    def _resolve_trust_db(self) -> Path:
        if self._db_has_key(self.shared_db, "content.trust.model.key"):
            return self.shared_db
        if self._db_has_key(self.legacy_db, "content.trust.model.key"):
            return self.legacy_db
        if self.shared_db.is_file():
            return self.shared_db
        return self.legacy_db

    def _uri_key(self, item: dict):
        uri = item.get("uri") if isinstance(item.get("uri"), dict) else {}
        scheme = uri.get("scheme")
        if scheme == "file":
            return (uri.get("fsPath") or uri.get("path") or ""), False
        if scheme:
            path = uri.get("external") or f"{scheme}://{uri.get('authority', '')}{uri.get('path', '')}"
            return path, True
        return "", True

    def _read_trust_model(self):
        db = self._resolve_trust_db()
        if not db.is_file():
            return [], db, None
        conn = None
        try:
            conn = _sqlite_ro(db, timeout=2.0)
            row = conn.execute("SELECT value FROM ItemTable WHERE key = 'content.trust.model.key'").fetchone()
            if not row or row[0] is None:
                return [], db, None
            raw = row[0].decode("utf-8", "replace") if isinstance(row[0], bytes) else str(row[0])
            data = json.loads(raw)
            items = data.get("uriTrustInfo") if isinstance(data, dict) else []
            return ([x for x in items if isinstance(x, dict)] if isinstance(items, list) else []), db, None
        except (sqlite3.Error, json.JSONDecodeError) as e:
            return [], db, str(e)
        finally:
            if conn is not None:
                conn.close()

    def _extract_vscode_settings_rules(self, data: dict):
        rules = {}
        trust = []
        chat_approvals = []
        sandbox = []
        chat_keys = {
            "chat.permissions.default",
            "chat.defaultConfiguration",
            "chat.tools.autoApprove",
            "chat.tools.global.autoApprove",
            "chat.tools.terminal.autoApprove",
            "chat.tools.urls.autoApprove",
        }
        for k in sorted(data.keys()):
            v = data[k]
            if k.startswith("security.workspace.trust."):
                trust.append(f"{k} = {json.dumps(v, ensure_ascii=False)}")
            elif k in chat_keys:
                chat_approvals.append(f"{k} = {json.dumps(v, ensure_ascii=False)}")
            elif k.startswith("chat.agent.sandbox."):
                sandbox.append(f"{k} = {json.dumps(v, ensure_ascii=False)}")
        if trust:
            rules["trust"] = trust
        if chat_approvals:
            rules["chat / approvals"] = chat_approvals
        if sandbox:
            rules["sandbox"] = sandbox
        return rules

    def _project_files(self, path: str):
        p = Path(path)
        if not p.is_dir():
            return []
        f = p / ".vscode" / "settings.json"
        if not f.is_file():
            return []
        data, err = load_jsonc(f)
        rules = self._extract_vscode_settings_rules(data) if isinstance(data, dict) else {}
        if not rules and err is None:
            return []
        return [file_entry(f, "workspace", rules, err, set())]

    def scan(self):
        self.known_files = set()
        self.known_paths = set()
        items, db, db_err = self._read_trust_model()
        projects = []
        seen = set()
        for item in items:
            if item.get("trusted") is not True:
                continue
            path, is_remote = self._uri_key(item)
            if not path or path in seen:
                continue
            seen.add(path)
            self.known_paths.add(path)
            exists = True if is_remote else Path(path).is_dir()
            projects.append({
                "path": path,
                "exists": exists,
                "trusted": True,
                "trustLabel": "trusted (remote)" if is_remote else "trusted",
                "wide": False if is_remote else is_wide(path, self.home),
                "source": "remote" if is_remote else "record",
                "forgettable": True,
                "legacy": [],
                "files": [] if (is_remote or not exists) else self._project_files(path),
            })

        globals_ = []
        trust_disabled = False
        perm_default = None
        auto_approve = False
        if self.settings_file.is_file():
            cfg, err = load_jsonc(self.settings_file)
            rules = self._extract_vscode_settings_rules(cfg) if isinstance(cfg, dict) else {}
            if rules or err is not None:
                globals_.append(file_entry(self.settings_file, "user settings", rules, err, set()))
            if isinstance(cfg, dict):
                trust_disabled = cfg.get("security.workspace.trust.enabled") is False
                perm_default = cfg.get("chat.permissions.default")
                auto_approve = (
                    cfg.get("chat.tools.autoApprove") is True
                    or cfg.get("chat.tools.global.autoApprove") is True
                )

        if self.agent_host_cfg.is_file():
            acfg, aerr = load_json(self.agent_host_cfg)
            perms = (acfg or {}).get("permissions", {}) if isinstance(acfg, dict) else {}
            rules = {k: rule_list(perms.get(k)) for k in VSCODE_KINDS}
            rules = {k: v for k, v in rules.items() if v}
            if aerr is None and rules:
                self.known_files.add(str(self.agent_host_cfg))
            if rules or aerr is not None:
                edit_kinds = (set(VSCODE_KINDS) & set(rules)) if aerr is None else set()
                globals_.append(file_entry(self.agent_host_cfg, "agent host", rules, aerr, edit_kinds))

        running = proc_running(("Code.exe",)) if sys.platform == "win32" else proc_running((), ("Visual Studio Code.app/Contents/MacOS/Code",))
        warnings = []
        if db_err:
            warnings.append(f"Cannot read {db.name}: {db_err}")
        if trust_disabled:
            warnings.append("VS Code Workspace Trust is disabled globally (security.workspace.trust.enabled = false).")
        if perm_default == "autopilot":
            warnings.append("VS Code chat permissions default is set to autopilot.")
        if auto_approve:
            warnings.append("VS Code global chat tool auto-approve is enabled.")
        wide = [p["path"] for p in projects if p["wide"] and p["trusted"]]
        if wide:
            warnings.append("VS Code trusts a wide folder (" + ", ".join(wide) + "), which automatically trusts all subfolders inside it.")
        if running:
            warnings.append("VS Code is running. Quit VS Code before untrusting or forgetting folders so it does not overwrite state.vscdb on exit.")
        mode_text = f"chat {perm_default}" if isinstance(perm_default, str) else None
        return ClaudeTool._pack(self, projects, globals_, warnings, str(db), running, mode_text)

    def untrust(self, path):
        if path not in self.known_paths:
            raise PermissionError("path not in last scan")
        return self.forget([path])

    def forget(self, paths):
        targets = {p for p in paths if p in self.known_paths}
        db = self._resolve_trust_db()
        if not targets or not db.is_file():
            return 0
        conn = sqlite3.connect(str(db), timeout=5.0)
        try:
            row = conn.execute("SELECT value FROM ItemTable WHERE key = 'content.trust.model.key'").fetchone()
            if not row or row[0] is None:
                return 0
            raw = row[0].decode("utf-8", "replace") if isinstance(row[0], bytes) else str(row[0])
            data = json.loads(raw)
            infos = data.get("uriTrustInfo") if isinstance(data, dict) else None
            if not isinstance(infos, list):
                return 0
            kept = []
            removed = []
            for item in infos:
                if isinstance(item, dict) and self._uri_key(item)[0] in targets:
                    removed.append(item)
                else:
                    kept.append(item)
            if not removed:
                return 0
            stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 10**6:06d}"
            self.backups.write_json(
                self.backups.root / f"vscode_trust.{stamp}.json",
                {"db": str(db), "removed": removed, "previous": data},
            )
            data["uriTrustInfo"] = kept
            payload = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
            conn.execute("UPDATE ItemTable SET value = ? WHERE key = 'content.trust.model.key'", (payload,))
            conn.commit()
            return len({self._uri_key(item)[0] for item in removed})
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def missing(self):
        items, _, _ = self._read_trust_model()
        out = []
        for item in items:
            if item.get("trusted") is not True:
                continue
            path, is_remote = self._uri_key(item)
            if not is_remote and path and path not in out and not Path(path).is_dir():
                out.append(path)
        return out

    def remove_rule(self, file, kind, rule):
        if file not in self.known_files:
            raise PermissionError("file not in last scan")
        if kind not in VSCODE_KINDS:
            raise ValueError("bad kind")
        f = Path(file)
        data, err = load_json(f)
        if err or not isinstance(data, dict):
            raise ValueError(f"cannot parse {file}: {err}")
        perms = data.get("permissions")
        if not isinstance(perms, dict) or not isinstance(perms.get(kind), list) or rule not in perms[kind]:
            raise KeyError(rule)
        perms[kind].remove(rule)
        self.backups.write_json(f, data)
        return 1

    def usage(self):
        items, _, _ = self._read_trust_model()
        trusted_n = sum(1 for item in items if isinstance(item, dict) and item.get("trusted") is True)
        stats = []
        if trusted_n or self._resolve_trust_db().is_file():
            stats.append({"label": "Trusted folders", "value": str(trusted_n)})

        for db in (self.shared_db, self.legacy_db):
            if not db.is_file():
                continue
            conn = None
            try:
                conn = _sqlite_ro(db, timeout=2.0)
                row = conn.execute("SELECT value FROM ItemTable WHERE key = 'chat.dailyUsage'").fetchone()
                if row and row[0] is not None:
                    raw = row[0].decode("utf-8", "replace") if isinstance(row[0], bytes) else str(row[0])
                    du = json.loads(raw)
                    if isinstance(du, dict):
                        if du.get("sessionsTotal") is not None:
                            stats.append({"label": "Chat sessions", "value": str(du["sessionsTotal"])})
                        if du.get("messagesTotal") is not None:
                            stats.append({"label": "Chat messages", "value": str(du["messagesTotal"])})
                        break
            except (sqlite3.Error, json.JSONDecodeError):
                pass
            finally:
                if conn is not None:
                    conn.close()

        if self.settings_file.is_file():
            cfg, _ = load_jsonc(self.settings_file)
            if isinstance(cfg, dict) and isinstance(cfg.get("chat.permissions.default"), str):
                stats.append({"label": "Chat mode", "value": cfg["chat.permissions.default"]})

        if not stats:
            return _usage_pack(self, "unavailable", "VS Code storage", note="VS Code storage not found.")
        return _usage_pack(self, "local", "VS Code storage", note="IDE workspace trust & built-in chat stats.", stats=stats)

    def version_info(self):
        installed = None
        ierr = None
        if sys.platform == "darwin":
            for app in (Path("/Applications/Visual Studio Code.app"), self.home / "Applications" / "Visual Studio Code.app"):
                plist = app / "Contents" / "Info.plist"
                if plist.is_file():
                    try:
                        info = plistlib.loads(plist.read_bytes())
                        installed, _ = _parse_semver(info.get("CFBundleShortVersionString"))
                        if installed:
                            break
                    except (OSError, Exception) as e:
                        ierr = str(e)
        elif sys.platform == "win32":
            exe = _win_app_exe("vscode")
            if exe:
                pkg = Path(exe).parent / "resources" / "app" / "package.json"
                data, err = load_json(pkg)
                if isinstance(data, dict):
                    installed, _ = _parse_semver(data.get("version"))
                elif err:
                    ierr = err
        if not installed:
            cli = _find_cli("code", self.home)
            if cli:
                installed, ierr = _run_cli_version(cli)
        if not installed:
            return _version_pack(self, None, None, False, "Visual Studio Code", can_update=False, note=ierr or "VS Code not found.")
        latest, lerr = _fetch_vscode_latest()
        avail = _version_lt(installed, latest)
        note = f"Check failed: {lerr}" if lerr else ("Update inside VS Code (Code → Check for Updates)." if avail else "Updates managed inside VS Code.")
        return _version_pack(self, installed, latest, avail, "VS Code update API", can_update=False, note=note)

    def update(self):
        raise RuntimeError("VS Code manages its own updates (use Code → Check for Updates).")

    def privacy(self):
        scfg, _ = load_jsonc(self.settings_file)
        settings_telem = scfg.get("telemetry.telemetryLevel") if isinstance(scfg, dict) else None
        acfg, _ = load_json(self.agent_host_cfg)
        agent_present = isinstance(acfg, dict)
        agent_telem = acfg.get("telemetryLevel") if agent_present else None
        edit_telem = acfg.get("editTelemetryEnabled") if agent_present else None
        disable_repo = acfg.get("disableRepoInfoTelemetry") if agent_present else None

        telem_off = (
            settings_telem == "off"
            and (not agent_present or agent_telem == "off")
            and edit_telem is not True
        )
        details = [f"settings telemetry.telemetryLevel={settings_telem or 'all (default)'}"]
        if agent_present:
            details.append(f"agent-host telemetryLevel={agent_telem or 'unset'}")
            if edit_telem is not None:
                details.append(f"editTelemetryEnabled={edit_telem}")
            if disable_repo is not None:
                details.append(f"disableRepoInfoTelemetry={disable_repo}")

        status = "account" if telem_off else "telemetry"
        label = "Check account" if telem_off else "Telemetry on"
        if telem_off:
            telemetry = "Disabled locally (telemetryLevel=off)"
        else:
            parts = [f"telemetryLevel={settings_telem or agent_telem or 'all'}"]
            if edit_telem is True:
                parts.append("editTelemetry=on")
            if disable_repo is False:
                parts.append("repoInfo=on")
            telemetry = ", ".join(parts)
        _, serr_pure = load_json(self.settings_file)
        _, aerr_pure = load_json(self.agent_host_cfg)
        can_disable = (not telem_off) and (serr_pure is None) and (aerr_pure is None)
        disable_hint = (
            'Sets "telemetry.telemetryLevel": "off" in Code/User/settings.json and disables agent-host telemetry (backed up first).'
            if can_disable
            else None
        )
        return _privacy_pack(
            self,
            status,
            label,
            "Copilot training is a GitHub account setting (check GitHub Copilot privacy features).",
            telemetry,
            "https://github.com/settings/copilot/features",
            "GitHub Copilot",
            details,
            can_disable,
            disable_hint,
        )

    def disable_telemetry(self):
        changed = 0
        if self.settings_file.is_file():
            sdata, serr = load_json(self.settings_file)
            if serr or not isinstance(sdata, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {serr}")
        else:
            sdata = {}
        if sdata.get("telemetry.telemetryLevel") != "off":
            sdata["telemetry.telemetryLevel"] = "off"
            self.backups.write_json(self.settings_file, sdata)
            changed += 1

        if self.agent_host_cfg.is_file():
            adata, aerr = load_json(self.agent_host_cfg)
            if aerr or not isinstance(adata, dict):
                raise ValueError(f"cannot parse {self.agent_host_cfg}: {aerr}")
            adata["telemetryLevel"] = "off"
            adata["editTelemetryEnabled"] = False
            adata["disableRepoInfoTelemetry"] = True
            self.backups.write_json(self.agent_host_cfg, adata)
            changed += 1
        return changed

    def settings_info(self):
        _, serr_pure = load_json(self.settings_file)
        _, aerr_pure = load_json(self.agent_host_cfg)
        s_editable = serr_pure is None
        a_editable = (aerr_pure is None) and self.agent_host_cfg.is_file()
        scfg, _ = load_jsonc(self.settings_file)
        scfg = scfg if isinstance(scfg, dict) else {}
        perm = scfg.get("chat.permissions.default") if isinstance(scfg.get("chat.permissions.default"), str) else "default"
        sb = str(scfg.get("chat.agent.sandbox.enabled", "off"))
        wt = scfg.get("security.workspace.trust.enabled") is not False
        tl = scfg.get("telemetry.telemetryLevel") if isinstance(scfg.get("telemetry.telemetryLevel"), str) else "all"
        controls = []
        if s_editable:
            controls = [
                {
                    "key": "chat.permissions.default",
                    "label": "Chat permissions default",
                    "type": "select",
                    "value": perm,
                    "options": ["default", "autopilot"],
                    "warn": ["autopilot"],
                },
                {
                    "key": "chat.agent.sandbox.enabled",
                    "label": "Agent sandbox",
                    "type": "select",
                    "value": sb,
                    "options": ["on", "off"],
                    "warn": ["off"],
                },
                {
                    "key": "security.workspace.trust.enabled",
                    "label": "Workspace Trust enabled",
                    "type": "bool",
                    "value": wt,
                    "warn": [False],
                },
                {
                    "key": "telemetry.telemetryLevel",
                    "label": "Telemetry level",
                    "type": "select",
                    "value": tl,
                    "options": ["off", "crash", "error", "all"],
                    "warn": ["all"],
                },
            ]
        return _settings_pack(
            perm,
            sb if sb in ("on", "off") else "default",
            editable=s_editable or a_editable,
            controls=controls,
            add_rule_kinds=VSCODE_KINDS if a_editable else [],
            rule_placeholder="e.g. WebFetch(docs.python.org)",
        )

    def set_setting(self, key: str, value):
        if self.settings_file.is_file():
            sdata, serr = load_json(self.settings_file)
            if serr or not isinstance(sdata, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {serr}")
        else:
            sdata = {}
        if key == "chat.permissions.default":
            if value not in ("default", "autopilot"):
                raise ValueError(f"invalid chat.permissions.default: {value}")
            if value == "default":
                sdata.pop(key, None)
            else:
                sdata[key] = value
        elif key == "chat.agent.sandbox.enabled":
            if value not in ("on", "off"):
                raise ValueError(f"invalid sandbox setting: {value}")
            sdata[key] = value
        elif key == "security.workspace.trust.enabled":
            if not isinstance(value, bool):
                raise ValueError("security.workspace.trust.enabled must be boolean")
            sdata[key] = value
        elif key == "telemetry.telemetryLevel":
            if value not in ("off", "crash", "error", "all"):
                raise ValueError(f"invalid telemetryLevel: {value}")
            sdata[key] = value
            if value == "off" and self.agent_host_cfg.is_file():
                adata, aerr = load_json(self.agent_host_cfg)
                if aerr is None and isinstance(adata, dict):
                    adata["telemetryLevel"] = "off"
                    adata["editTelemetryEnabled"] = False
                    adata["disableRepoInfoTelemetry"] = True
                    self.backups.write_json(self.agent_host_cfg, adata)
        else:
            raise ValueError(f"unknown VS Code setting: {key}")
        self.backups.write_json(self.settings_file, sdata)
        return 1

    def add_rule(self, kind: str, rule: str):
        if kind not in VSCODE_KINDS:
            raise ValueError("bad kind")
        rule = str(rule or "").strip()
        if not rule:
            raise ValueError("rule cannot be empty")
        if not self.agent_host_cfg.is_file():
            raise FileNotFoundError("agent-host-config.json not found")
        data, err = load_json(self.agent_host_cfg)
        if err or not isinstance(data, dict):
            raise ValueError(f"cannot parse {self.agent_host_cfg}: {err}")
        perms = data.setdefault("permissions", {})
        if not isinstance(perms, dict):
            raise ValueError("permissions is not an object")
        items = perms.setdefault(kind, [])
        if not isinstance(items, list):
            raise ValueError(f"permissions.{kind} is not a list")
        if rule not in items:
            items.append(rule)
        self.backups.write_json(self.agent_host_cfg, data)
        return 1

    def config_paths(self) -> list[Path]:
        return [self.user_dir, self.home / ".vscode-shared"]

    def _install_plan(self):
        pm = _detect_pkg_managers(self.home)
        app_path = None
        if sys.platform == "darwin":
            for cand in (Path("/Applications/Visual Studio Code.app"), self.home / "Applications" / "Visual Studio Code.app"):
                if cand.exists():
                    app_path = str(cand)
                    break
        elif sys.platform == "win32":
            app_path = _win_app_exe("vscode")
        cli = _find_cli("code", self.home)
        installed = bool(app_path or cli)
        primary_path = app_path or cli
        resolved = primary_path
        if primary_path:
            try:
                resolved = str(Path(primary_path).resolve())
            except OSError:
                resolved = primary_path

        running = proc_running(("Code.exe",)) if sys.platform == "win32" else proc_running((), ("Visual Studio Code.app/Contents/MacOS/Code",))
        method = "none"
        can_install = False
        install_cmd = None
        install_argv = None
        can_uninst = False
        uninst_cmd = None
        uninst_argv = None
        note = None

        if not installed:
            if sys.platform == "win32" and pm.get("winget"):
                can_install = True
                install_cmd = "winget install --id Microsoft.VisualStudioCode -e --accept-package-agreements --accept-source-agreements"
                install_argv = [pm["winget"], "install", "--id", "Microsoft.VisualStudioCode", "-e", "--accept-package-agreements", "--accept-source-agreements"]
            elif sys.platform == "darwin" and pm.get("brew"):
                can_install = True
                install_cmd = "brew install --cask visual-studio-code"
                install_argv = [pm["brew"], "install", "--cask", "visual-studio-code"]
            else:
                note = "Download from https://code.visualstudio.com"
        else:
            if sys.platform == "darwin":
                cask_dirs = (
                    Path("/opt/homebrew/Caskroom/visual-studio-code"),
                    Path("/usr/local/Caskroom/visual-studio-code"),
                )
                if pm.get("brew") and any(d.exists() for d in cask_dirs):
                    method = "brew-cask"
                    can_uninst = True
                    uninst_cmd = "brew uninstall --cask visual-studio-code"
                    uninst_argv = [pm["brew"], "uninstall", "--cask", "visual-studio-code"]
                else:
                    method = "app"
                    note = "Drag Visual Studio Code.app from /Applications to Trash to uninstall."
            elif sys.platform == "win32":
                method = "app"
                if pm.get("winget"):
                    can_uninst = True
                    uninst_cmd = "winget uninstall --id Microsoft.VisualStudioCode -e --silent"
                    uninst_argv = [pm["winget"], "uninstall", "--id", "Microsoft.VisualStudioCode", "-e", "--silent"]
                    note = "Uses winget to uninstall VS Code (keeps settings in AppData/Roaming/Code)."
                else:
                    note = "Uninstall via Windows Settings -> Apps -> Visual Studio Code."
            else:
                method = "app"
                note = "Remove VS Code via your OS package manager."

        existing_cfg = [str(p) for p in self.config_paths() if p.exists() or p.is_symlink()]
        pack = _install_pack(
            self,
            installed=installed,
            method=method,
            cli_path=primary_path,
            resolved_path=resolved,
            can_install=can_install,
            install_cmd=install_cmd,
            can_uninstall=can_uninst,
            uninstall_cmd=uninst_cmd,
            uninstall_paths=[],
            note=note,
            config_dir=str(self.user_dir),
            config_exists=bool(existing_cfg),
            running=running,
            config_paths=existing_cfg,
            can_clean_config=(not installed) and bool(existing_cfg),
        )
        return pack, install_argv, uninst_argv

    def install_info(self):
        return self._install_plan()[0]

    def install(self):
        pack, install_argv, _ = self._install_plan()
        return _exec_cli_install(self, pack, install_argv)

    def uninstall(self):
        pack, _, uninst_argv = self._install_plan()
        return _exec_cli_uninstall(self, pack, uninst_argv, [], ())


class CopilotTool:
    id = "copilot"
    name = "Copilot CLI"
    _cli_name = "copilot"

    def __init__(self, home: Path, backups: Backups):
        self.home = home
        self.backups = backups
        self.root = home / ".copilot"
        self.config_file = self.root / "config.json"
        self.settings_file = self.root / "settings.json"
        self.perms_file = self.root / "permissions-config.json"
        self.sessions_dir = self.root / "session-state"
        self.known_files: set[str] = set()
        self.known_paths: set[str] = set()

    def _read_config(self):
        cfg, err = load_jsonc(self.config_file)
        trusted = []
        if isinstance(cfg, dict):
            for key in ("trustedFolders", "trusted_folders"):
                vals = cfg.get(key)
                if isinstance(vals, list):
                    for item in vals:
                        if isinstance(item, str) and item and item not in trusted:
                            trusted.append(item)
        return cfg, trusted, err

    def _leading_comments(self, path: Path) -> str:
        if not path.is_file():
            return ""
        try:
            lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        except OSError:
            return ""
        kept = []
        for ln in lines:
            st = ln.strip()
            if not st or st.startswith("//"):
                kept.append(ln)
            else:
                break
        return "".join(kept)

    def _write_config_dict(self, cfg: dict):
        header = self._leading_comments(self.config_file)
        body = json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"
        self.backups.write_text(self.config_file, header + body, 0o600)

    def _session_cwds(self) -> dict[str, list[Path]]:
        cwds: dict[str, list[Path]] = {}
        if not self.sessions_dir.is_dir():
            return cwds
        try:
            entries = sorted(self.sessions_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            return cwds
        for d in entries:
            if not d.is_dir() or d.name.startswith("."):
                continue
            wy = d / "workspace.yaml"
            if not wy.is_file():
                continue
            try:
                text = wy.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for ln in text.splitlines():
                if ln.startswith("cwd:"):
                    val = ln.split(":", 1)[1].strip()
                    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                        val = val[1:-1]
                    if val:
                        cwds.setdefault(val, []).append(d)
                    break
        return cwds

    def _extract_settings_rules(self, data: dict):
        rules = {}
        for k in COPILOT_KINDS:
            items = rule_list(data.get(k))
            if items:
                rules[k] = items
        settings_items = []
        for k in ("defaultMode", "defaultPermissionMode", "model", "autoUpdate"):
            if k in data:
                settings_items.append(f"{k} = {json.dumps(data[k], ensure_ascii=False)}")
        for k in sorted(data.keys()):
            if k == "sandbox" or k.startswith("sandbox."):
                settings_items.append(f"{k} = {json.dumps(data[k], ensure_ascii=False)}")
        if settings_items:
            rules["settings"] = settings_items
        return rules

    def _settings_entry(self, path: Path, scope: str):
        if not path.is_file():
            return None
        pure_data, pure_err = load_json(path)
        editable = isinstance(pure_data, dict) and pure_err is None
        if editable:
            data, err = pure_data, None
        else:
            data, err = load_jsonc(path)
        rules = self._extract_settings_rules(data) if isinstance(data, dict) else {}
        if editable and any(k in rules for k in COPILOT_KINDS):
            self.known_files.add(str(path))
        if not rules and err is None:
            return None
        edit_kinds = (set(COPILOT_KINDS) & set(rules)) if editable else set()
        return file_entry(path, scope, rules, err, edit_kinds)

    def _project_files(self, path: str):
        p = Path(path)
        if not p.is_dir():
            return []
        files = []
        for fname, scope in (("settings.json", "repo"), ("settings.local.json", "repo (local)")):
            f = p / ".github" / "copilot" / fname
            entry = self._settings_entry(f, scope)
            if entry:
                files.append(entry)
        return files

    def _perms_rules(self):
        if not self.perms_file.is_file():
            return None
        data, err = load_jsonc(self.perms_file)
        rules = {}
        if isinstance(data, dict):
            summary = []
            for k, v in sorted(data.items()):
                if isinstance(v, list):
                    for item in v:
                        summary.append(f"{k}: {item}")
                elif isinstance(v, dict):
                    summary.append(f"{k}: {json.dumps(v, ensure_ascii=False)}")
                else:
                    summary.append(f"{k} = {json.dumps(v, ensure_ascii=False)}")
            if summary:
                rules["saved"] = summary
        if not rules and err is None:
            return None
        return file_entry(self.perms_file, "permissions", rules, err, set())

    def _tail_lines(self, path: Path, max_bytes: int = 524288) -> list[str]:
        try:
            size = path.stat().st_size
            with path.open("rb") as f:
                if size > max_bytes:
                    f.seek(size - max_bytes)
                raw = f.read().decode("utf-8", errors="replace")
            lines = raw.splitlines()
            if size > max_bytes and lines:
                lines = lines[1:]
            return lines
        except OSError:
            return []

    def scan(self):
        self.known_files = set()
        self.known_paths = set()
        cfg, trusted_list, cfg_err = self._read_config()
        sess_map = self._session_cwds()
        projects = []
        seen = set()

        for path in trusted_list:
            if path in seen:
                continue
            seen.add(path)
            self.known_paths.add(path)
            exists = Path(path).is_dir()
            projects.append({
                "path": path,
                "exists": exists,
                "trusted": True,
                "trustLabel": "trusted",
                "wide": is_wide(path, self.home),
                "source": "record",
                "forgettable": True,
                "legacy": [],
                "files": self._project_files(path) if exists else [],
            })

        for path in sorted(sess_map.keys()):
            if path in seen:
                continue
            seen.add(path)
            self.known_paths.add(path)
            exists = Path(path).is_dir()
            projects.append({
                "path": path,
                "exists": exists,
                "trusted": None,
                "trustLabel": "session history",
                "wide": is_wide(path, self.home),
                "source": "session",
                "forgettable": not exists,
                "legacy": [],
                "files": self._project_files(path) if exists else [],
            })

        globals_ = []
        u_entry = self._settings_entry(self.settings_file, "user")
        if u_entry:
            globals_.append(u_entry)
        p_entry = self._perms_rules()
        if p_entry:
            globals_.append(p_entry)

        scfg, _ = load_jsonc(self.settings_file)
        default_mode = scfg.get("defaultMode") if isinstance(scfg, dict) else None
        perm_mode = scfg.get("defaultPermissionMode") if isinstance(scfg, dict) else None
        model = scfg.get("model") if isinstance(scfg, dict) else None

        running = proc_running(("copilot",))
        warnings = []
        if cfg_err:
            warnings.append(f"Cannot parse {self.config_file.name}: {cfg_err}")
        if perm_mode == "allow-all":
            warnings.append("Copilot CLI defaultPermissionMode is allow-all (auto-approves tool requests).")
        if default_mode == "autopilot":
            warnings.append("Copilot CLI defaultMode is set to autopilot.")
        wide = [p["path"] for p in projects if p["wide"] and p["trusted"]]
        if wide:
            warnings.append("Copilot CLI trusts a wide folder (" + ", ".join(wide) + "), which automatically trusts all subfolders inside it.")
        if running:
            warnings.append("Copilot CLI is running and may update ~/.copilot/config.json.")

        mode_bits = []
        if isinstance(default_mode, str) and default_mode:
            mode_bits.append(f"mode {default_mode}")
        if isinstance(perm_mode, str) and perm_mode:
            mode_bits.append(f"permissions {perm_mode}")
        if isinstance(model, str) and model:
            mode_bits.append(f"model {model}")
        mode_text = " · ".join(mode_bits) if mode_bits else None
        return ClaudeTool._pack(self, projects, globals_, warnings, str(self.config_file), running, mode_text)

    def untrust(self, path):
        if path not in self.known_paths:
            raise PermissionError("path not in last scan")
        if not self.config_file.is_file():
            return 0
        cfg, err = load_jsonc(self.config_file)
        if err or not isinstance(cfg, dict):
            raise ValueError(f"cannot parse {self.config_file}: {err}")
        changed = False
        for key in ("trustedFolders", "trusted_folders"):
            vals = cfg.get(key)
            if isinstance(vals, list) and path in vals:
                cfg[key] = [v for v in vals if v != path]
                changed = True
        if not changed:
            return 0
        self._write_config_dict(cfg)
        return 1

    def forget(self, paths):
        targets = [p for p in paths if p in self.known_paths]
        if not targets:
            return 0
        target_set = set(targets)
        touched = set()

        if self.config_file.is_file():
            cfg, err = load_jsonc(self.config_file)
            if err or not isinstance(cfg, dict):
                raise ValueError(f"cannot parse {self.config_file}: {err}")
            cfg_changed = False
            for key in ("trustedFolders", "trusted_folders"):
                vals = cfg.get(key)
                if isinstance(vals, list):
                    kept = []
                    for v in vals:
                        if isinstance(v, str) and v in target_set:
                            touched.add(v)
                            cfg_changed = True
                        else:
                            kept.append(v)
                    if cfg_changed:
                        cfg[key] = kept
            if cfg_changed:
                self._write_config_dict(cfg)

        sess_map = self._session_cwds()
        dest_root = None
        for path in targets:
            if not Path(path).is_dir() and path in sess_map:
                if dest_root is None:
                    self.backups.root.mkdir(parents=True, exist_ok=True)
                    stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 10**6:06d}"
                    dest_root = self.backups.root / f"copilot_sessions.{stamp}"
                    dest_root.mkdir(parents=True, exist_ok=True)
                for sdir in sess_map[path]:
                    if sdir.exists():
                        shutil.move(str(sdir), str(dest_root / sdir.name))
                        touched.add(path)
        return len(touched)

    def missing(self):
        _, trusted_list, _ = self._read_config()
        sess_map = self._session_cwds()
        paths = list(trusted_list)
        for p in sorted(sess_map.keys()):
            if p not in paths:
                paths.append(p)
        return [p for p in paths if not Path(p).is_dir()]

    def remove_rule(self, file, kind, rule):
        if file not in self.known_files:
            raise PermissionError("file not in last scan")
        if kind not in COPILOT_KINDS:
            raise ValueError("bad kind")
        f = Path(file)
        data, err = load_json(f)
        if err or not isinstance(data, dict):
            raise ValueError(f"cannot parse {file}: {err}")
        items = data.get(kind)
        if not isinstance(items, list) or rule not in items:
            raise KeyError(rule)
        items.remove(rule)
        if not items:
            data.pop(kind, None)
        self.backups.write_json(f, data)
        return 1

    def usage(self):
        _, trusted_list, _ = self._read_config()
        session_dirs = []
        if self.sessions_dir.is_dir():
            try:
                session_dirs = sorted(
                    [d for d in self.sessions_dir.iterdir() if d.is_dir() and not d.name.startswith(".")],
                    key=lambda d: d.stat().st_mtime,
                    reverse=True,
                )
            except OSError:
                session_dirs = []

        snapshots = None
        updated_at = None
        for d in session_dirs[:15]:
            ev = d / "events.jsonl"
            if not ev.is_file() or ev.stat().st_size == 0:
                continue
            for ln in reversed(self._tail_lines(ev, 524288)):
                if "quotaSnapshots" not in ln:
                    continue
                try:
                    obj = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                data = obj.get("data") if isinstance(obj, dict) else None
                if not isinstance(data, dict):
                    continue
                qs = data.get("quotaSnapshots")
                if not isinstance(qs, dict) and isinstance(data.get("usage"), dict):
                    qs = data["usage"].get("quotaSnapshots")
                if isinstance(qs, dict) and qs:
                    snapshots = qs
                    ts_raw = obj.get("timestamp")
                    if isinstance(ts_raw, str):
                        _, updated_at = _fmt_iso(ts_raw, with_year=True)
                    break
            if snapshots:
                break

        limits = []
        stats = []
        any_reset = False
        now = time.time()
        if isinstance(snapshots, dict):
            ordered_keys = (["premium_interactions"] if "premium_interactions" in snapshots else []) + [
                k for k in sorted(snapshots.keys()) if k != "premium_interactions"
            ]
            for k in ordered_keys:
                snap = snapshots.get(k)
                if not isinstance(snap, dict):
                    continue
                ent_req = snap.get("entitlementRequests")
                if snap.get("isUnlimitedEntitlement") or not isinstance(ent_req, (int, float)) or ent_req <= 0:
                    continue
                rem_pct = snap.get("remainingPercentage")
                used_req = snap.get("usedRequests")
                if rem_pct is not None:
                    used_pct = 100.0 - float(rem_pct)
                elif used_req is not None and ent_req:
                    used_pct = (float(used_req) / float(ent_req)) * 100.0
                else:
                    used_pct = None
                res_ts, res_str = _fmt_iso(snap.get("resetDate"))
                is_reset = bool(res_ts and res_ts < now)
                if is_reset:
                    any_reset = True
                lbl = "Premium requests" if k == "premium_interactions" else k.replace("_", " ").title()
                res_txt = f"reset ({res_str})" if (is_reset and res_str) else res_str
                limits.append(_limit_item(lbl, 0.0 if is_reset else used_pct, res_txt, reset=is_reset))
                if used_req is not None:
                    val_str = f"{int(used_req) if float(used_req).is_integer() else used_req}/{int(ent_req) if float(ent_req).is_integer() else ent_req}"
                    stat_lbl = "Premium" if k == "premium_interactions" else lbl
                    stats.append({"label": stat_lbl, "value": val_str})

        if self.sessions_dir.is_dir():
            stats.append({"label": "Sessions", "value": str(len(session_dirs))})
        if trusted_list:
            stats.append({"label": "Trusted folders", "value": str(len(trusted_list))})
        scfg, _ = load_jsonc(self.settings_file)
        if isinstance(scfg, dict) and isinstance(scfg.get("model"), str) and scfg["model"]:
            stats.append({"label": "Model", "value": scfg["model"]})

        if limits:
            status = "stale" if any_reset else "ok"
            note = (
                "Quota snapshot from last session has reset — run copilot to refresh."
                if any_reset
                else "From latest Copilot session snapshot."
            )
        elif stats:
            status = "local"
            note = "Run a Copilot CLI session to capture quota snapshot."
        else:
            status = "unavailable"
            note = "No Copilot CLI session or config data found."

        return _usage_pack(self, status, "Copilot session log", updated_at=updated_at, note=note, limits=limits, stats=stats)

    def version_info(self):
        cli = _find_cli("copilot", self.home)
        if not cli:
            return _version_pack(self, None, None, False, "copilot", can_update=False, note="copilot CLI not found.")
        installed, ierr = _run_cli_version(cli)
        latest, lerr = _fetch_npm_latest("@github/copilot")
        avail = _version_lt(installed, latest)
        note = f"Check failed: {lerr}" if lerr else (ierr if not installed else None)
        return _version_pack(self, installed, latest, avail, "npm (@github/copilot)", note=note, update_cmd="copilot update")

    def update(self):
        cli = _find_cli("copilot", self.home)
        if not cli:
            raise FileNotFoundError("copilot CLI not found")
        return _run_update_cmd(self, [cli, "update"])

    def privacy(self):
        scfg, _ = load_jsonc(self.settings_file)
        enabled = []
        details = []
        if isinstance(scfg, dict):
            if scfg.get("telemetry.captureContent") is True:
                enabled.append("captureContent")
                details.append("telemetry.captureContent=True")
            tmap = scfg.get("telemetry")
            if isinstance(tmap, dict):
                if tmap.get("captureContent") is True and "captureContent" not in enabled:
                    enabled.append("captureContent")
                    details.append("telemetry.captureContent=True")
                cap = tmap.get("capture")
                if isinstance(cap, dict):
                    for k in ("prompts", "responses", "toolArguments", "toolOutput", "identity", "policyDetail"):
                        if cap.get(k) is True:
                            enabled.append(k)
                            details.append(f"telemetry.capture.{k}=True")
            for k in ("prompts", "responses", "toolArguments", "toolOutput", "identity", "policyDetail"):
                fk = f"telemetry.capture.{k}"
                if scfg.get(fk) is True and k not in enabled:
                    enabled.append(k)
                    details.append(f"{fk}=True")

        status = "telemetry" if enabled else "account"
        label = "Telemetry on" if enabled else "Check account"
        telemetry = (
            f"OTEL content capture enabled ({', '.join(enabled)})"
            if enabled
            else "OTEL content capture off (default)"
        )
        _, serr_pure = load_json(self.settings_file)
        can_disable = bool(enabled) and (serr_pure is None)
        disable_hint = "Turns off telemetry.capture* flags in ~/.copilot/settings.json (backed up first)." if can_disable else None
        return _privacy_pack(
            self,
            status,
            label,
            "Account setting — manage data sharing & model training in GitHub Copilot settings.",
            telemetry,
            "https://github.com/settings/copilot/features",
            "GitHub Copilot",
            details,
            can_disable,
            disable_hint,
        )

    def disable_telemetry(self):
        if not self.settings_file.is_file():
            return 0
        data, err = load_json(self.settings_file)
        if err or not isinstance(data, dict):
            raise ValueError(f"cannot parse {self.settings_file}: {err}")
        if "telemetry.captureContent" in data:
            data["telemetry.captureContent"] = False
        for k in ("prompts", "responses", "toolArguments", "toolOutput", "identity", "policyDetail"):
            fk = f"telemetry.capture.{k}"
            if fk in data:
                data[fk] = False
        tmap = data.get("telemetry")
        if isinstance(tmap, dict):
            if "captureContent" in tmap:
                tmap["captureContent"] = False
            cap = tmap.get("capture")
            if isinstance(cap, dict):
                for k in ("prompts", "responses", "toolArguments", "toolOutput", "identity", "policyDetail"):
                    if k in cap:
                        cap[k] = False
        self.backups.write_json(self.settings_file, data)
        return 1

    def settings_info(self):
        data, err = load_json(self.settings_file)
        editable = err is None and (data is None or isinstance(data, dict))
        scfg = data if isinstance(data, dict) else {}
        if not editable:
            alt, _ = load_jsonc(self.settings_file)
            scfg = alt if isinstance(alt, dict) else {}
        dmode = scfg.get("defaultMode") if isinstance(scfg.get("defaultMode"), str) else "interactive"
        pmode = scfg.get("defaultPermissionMode") if isinstance(scfg.get("defaultPermissionMode"), str) else "manual"
        controls = []
        if editable:
            controls = [
                {
                    "key": "defaultMode",
                    "label": "Default mode",
                    "type": "select",
                    "value": dmode,
                    "options": ["interactive", "plan", "autopilot"],
                    "warn": ["autopilot"],
                },
                {
                    "key": "defaultPermissionMode",
                    "label": "Default permission mode",
                    "type": "select",
                    "value": pmode,
                    "options": ["manual", "assisted", "allow-all"],
                    "warn": ["allow-all"],
                },
            ]
        return _settings_pack(
            f"{dmode} / {pmode}",
            "Command sandbox (CLI)",
            editable=editable,
            controls=controls,
            add_rule_kinds=COPILOT_KINDS if editable else [],
            rule_placeholder="e.g. github.com or https://docs.example.com",
        )

    def set_setting(self, key: str, value):
        if self.settings_file.is_file():
            data, err = load_json(self.settings_file)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {err}")
        else:
            data = {}
        if key == "defaultMode":
            if value not in ("interactive", "plan", "autopilot"):
                raise ValueError(f"invalid defaultMode: {value}")
            data[key] = value
        elif key == "defaultPermissionMode":
            if value not in ("manual", "assisted", "allow-all"):
                raise ValueError(f"invalid defaultPermissionMode: {value}")
            data[key] = value
        else:
            raise ValueError(f"unknown Copilot setting: {key}")
        self.backups.write_json(self.settings_file, data)
        return 1

    def add_rule(self, kind: str, rule: str):
        if kind not in COPILOT_KINDS:
            raise ValueError("bad kind")
        rule = str(rule or "").strip()
        if not rule:
            raise ValueError("rule cannot be empty")
        if self.settings_file.is_file():
            data, err = load_json(self.settings_file)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {err}")
        else:
            data = {}
        items = data.setdefault(kind, [])
        if not isinstance(items, list):
            raise ValueError(f"{kind} is not a list")
        if rule not in items:
            items.append(rule)
        self.backups.write_json(self.settings_file, data)
        return 1

    def config_paths(self) -> list[Path]:
        return [self.root]

    def _install_plan(self):
        plan = _cli_install_plan(
            self,
            "copilot",
            self.root,
            proc_running(("copilot",)),
            npm_pkg="@github/copilot",
            brew_cask="copilot-cli",
            winget_id="GitHub.Copilot",
            native_roots=((".local", "bin"), (".copilot", "bin")),
            install_order=("winget", "npm") if sys.platform == "win32" else ("brew-cask", "npm"),
        )
        pack = plan[0]
        cli = pack.get("cliPath")
        if cli:
            lc = cli.replace("\\", "/").lower()
            if "/microsoft vs code/" in lc and "copilot-shim" in lc:
                pack["method"] = "vscode-shim"
                pack["canUninstall"] = False
                pack["uninstallCmd"] = None
                pack["note"] = "Bundled with VS Code (copilot-shim) — uninstall via VS Code, or install standalone Copilot CLI."
        return plan

    def install_info(self):
        return self._install_plan()[0]

    def install(self):
        pack, install_argv, _, _, _ = self._install_plan()
        return _exec_cli_install(self, pack, install_argv)

    def uninstall(self):
        pack, _, uninst_argv, native_paths, native_roots = self._install_plan()
        return _exec_cli_uninstall(self, pack, uninst_argv, native_paths, native_roots)


_OLLAMA_BOOL_COLS = {
    "expose": ("Expose to network (0.0.0.0)", [True]),
    "agent": ("Agent mode", [True]),
    "tools": ("Tool calling", []),
    "browser": ("Browser access", [True]),
    "airplane_mode": ("Airplane mode (local-only)", [False]),
    "websearch_enabled": ("Web search enabled", [True]),
    "survey": ("Usage survey / feedback", [True]),
    "auto_update_enabled": ("Auto-update", []),
}
_OLLAMA_SAFE_SQL_COLS = {k: k for k in _OLLAMA_BOOL_COLS}


class OllamaTool:
    id = "ollama"
    name = "Ollama"
    _cli_name = "ollama"

    def __init__(self, home: Path, backups: Backups):
        self.home = home
        self.backups = backups
        self.root = home / ".ollama"
        if sys.platform == "win32":
            local_app = os.environ.get("LOCALAPPDATA") if home == Path.home() else None
            self.db_file = (Path(local_app) / "Ollama" / "db.sqlite") if local_app else (home / "AppData" / "Local" / "Ollama" / "db.sqlite")
        elif sys.platform == "darwin":
            self.db_file = home / "Library" / "Application Support" / "Ollama" / "db.sqlite"
        else:
            self.db_file = self.root / "db.sqlite"
        self.known_files: set[str] = set()
        self.known_paths: set[str] = set()

    def _read_settings_row(self):
        if not self.db_file.is_file():
            return None, None
        conn = None
        try:
            conn = _sqlite_ro(self.db_file, timeout=2.0)
            cur = conn.execute("SELECT * FROM settings WHERE id = 1")
            row = cur.fetchone()
            if row is None or cur.description is None:
                return None, None
            cols = [d[0] for d in cur.description]
            return dict(zip(cols, row)), None
        except sqlite3.Error as e:
            return None, str(e)
        finally:
            if conn is not None:
                conn.close()

    def _backup_settings_row(self, row: dict):
        stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 10**6:06d}"
        self.backups.write_json(
            self.backups.root / f"ollama_settings.{stamp}.json",
            {"db": str(self.db_file), "settings": row},
        )

    def scan(self):
        self.known_files = set()
        self.known_paths = set()
        row, err = self._read_settings_row()
        projects = []
        seen = set()
        wd = row.get("working_dir") if isinstance(row, dict) else None
        if isinstance(wd, str) and wd.strip():
            seen.add(wd)
            self.known_paths.add(wd)
            p = Path(wd)
            projects.append({
                "path": wd,
                "exists": p.is_dir(),
                "trusted": True,
                "trustLabel": "working dir",
                "wide": is_wide(wd, self.home),
                "source": "record",
                "forgettable": True,
                "legacy": [],
                "files": [],
            })
        md = row.get("models") if isinstance(row, dict) and isinstance(row.get("models"), str) and row.get("models").strip() else None
        if not md and (self.root / "models").is_dir():
            md = str(self.root / "models")
        if md and md not in seen:
            seen.add(md)
            self.known_paths.add(md)
            projects.append({
                "path": md,
                "exists": Path(md).is_dir(),
                "trusted": True,
                "trustLabel": "models dir",
                "wide": is_wide(md, self.home),
                "source": "models",
                "forgettable": False,
                "legacy": [],
                "files": [],
            })

        globals_ = []
        if isinstance(row, dict):
            summary = []
            for k in ("expose", "agent", "tools", "browser", "airplane_mode", "websearch_enabled", "turbo_enabled", "survey", "auto_update_enabled"):
                if k in row:
                    summary.append(f"{k} = {bool(row[k])}")
            for k in ("context_length", "selected_model"):
                if row.get(k):
                    summary.append(f"{k} = {row[k]}")
            if summary:
                globals_.append(file_entry(self.db_file, "settings db", {"settings": summary}, err, set()))

        running = proc_running(("ollama", "Ollama", "ollama app"))
        warnings = []
        if err:
            warnings.append(f"Cannot read {self.db_file.name}: {err}")
        if isinstance(row, dict):
            if row.get("expose"):
                warnings.append("Ollama expose is enabled — local server listens beyond 127.0.0.1.")
            if row.get("agent") or row.get("browser"):
                warnings.append("Ollama app agent or browser tool access is enabled in db.sqlite.")
        if isinstance(wd, str) and wd.strip() and is_wide(wd, self.home):
            warnings.append(f"Ollama working_dir is set to a wide folder ({wd}).")
        if running:
            warnings.append("Ollama is running. Close Ollama if DB edits appear reverted.")

        mode = "local"
        if isinstance(row, dict):
            if row.get("airplane_mode"):
                mode = "local-only"
            elif row.get("expose"):
                mode = "exposed"
            elif row.get("agent"):
                mode = "agent"
        return ClaudeTool._pack(self, projects, globals_, warnings, str(self.db_file), running, mode if row is not None else None)

    def untrust(self, path):
        if path not in self.known_paths:
            raise PermissionError("path not in last scan")
        return self.forget([path])

    def forget(self, paths):
        targets = {p for p in paths if p in self.known_paths}
        if not targets or not self.db_file.is_file():
            return 0
        row, err = self._read_settings_row()
        if err or not isinstance(row, dict):
            raise ValueError(f"cannot read {self.db_file}: {err}")
        wd = row.get("working_dir")
        if not isinstance(wd, str) or wd not in targets:
            return 0
        self._backup_settings_row(row)
        conn = sqlite3.connect(str(self.db_file), timeout=5.0)
        try:
            conn.execute("UPDATE settings SET working_dir = '' WHERE id = 1")
            conn.commit()
            return 1
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def missing(self):
        row, _ = self._read_settings_row()
        wd = row.get("working_dir") if isinstance(row, dict) else None
        if isinstance(wd, str) and wd.strip() and not Path(wd).is_dir():
            return [wd]
        return []

    def remove_rule(self, file, kind, rule):
        raise ValueError("Ollama settings db has no rule list; use Settings & Permissions toggles")

    def usage(self):
        row, _ = self._read_settings_row()
        md_raw = row.get("models") if isinstance(row, dict) and isinstance(row.get("models"), str) and row.get("models").strip() else None
        models_dir = Path(md_raw) if md_raw else (self.root / "models")
        manifests_dir = models_dir / "manifests"
        model_count = 0
        if manifests_dir.is_dir():
            try:
                model_count = sum(1 for p in manifests_dir.rglob("*") if p.is_file() and not p.name.startswith("."))
            except OSError:
                model_count = 0
        stats = []
        if model_count or models_dir.is_dir():
            stats.append({"label": "Models", "value": str(model_count)})
        if isinstance(row, dict) and row.get("selected_model"):
            stats.append({"label": "Selected", "value": str(row["selected_model"])})
        if self.db_file.is_file():
            conn = None
            try:
                conn = _sqlite_ro(self.db_file, timeout=2.0)
                crow = conn.execute("SELECT COUNT(*) FROM chats").fetchone()
                if crow:
                    stats.append({"label": "Chats", "value": str(crow[0])})
                urow = conn.execute("SELECT plan FROM users LIMIT 1").fetchone()
                plan = urow[0] if (urow and isinstance(urow[0], str) and urow[0]) else None
            except sqlite3.Error:
                plan = None
            finally:
                if conn is not None:
                    conn.close()
        else:
            plan = None
        if not stats:
            return _usage_pack(self, "unavailable", "Ollama local DB", note="No Ollama data found.")
        return _usage_pack(self, "local", "Ollama local DB", plan=plan, note="Local Ollama usage & models.", stats=stats)

    def version_info(self):
        cli = _find_cli("ollama", self.home)
        installed = None
        ierr = None
        if cli:
            installed, ierr = _run_cli_version(cli)
        if not installed and sys.platform == "darwin":
            installed, merr = _mac_app_version("Ollama", self.home)
            ierr = ierr or merr
        if not installed:
            return _version_pack(self, None, None, False, "ollama", can_update=False, note=ierr or "Ollama not found.")
        latest, lerr = _fetch_github_latest("ollama/ollama")
        avail = _version_lt(installed, latest)
        note = f"Check failed: {lerr}" if lerr else ("Update via Ollama app or package manager." if avail else None)
        return _version_pack(self, installed, latest, avail, "GitHub (ollama/ollama)", can_update=False, note=note)

    def update(self):
        raise RuntimeError("Ollama updates are managed inside Ollama.app or your package manager.")

    def privacy(self):
        row, err = self._read_settings_row()
        if not isinstance(row, dict):
            return _privacy_pack(self, "local", "No DB found", "Ollama DB not found locally.", details=[err] if err else [])
        survey_on = bool(row.get("survey"))
        air = bool(row.get("airplane_mode"))
        turbo = bool(row.get("turbo_enabled"))
        websearch = bool(row.get("websearch_enabled"))
        sel = str(row.get("selected_model") or "")
        is_cloud = (":cloud" in sel.lower()) or turbo
        details = [
            f"airplane_mode={air}",
            f"survey={survey_on}",
            f"websearch_enabled={websearch}",
            f"turbo_enabled={turbo}",
        ]
        if sel:
            details.append(f"selected_model={sel}")
        if survey_on:
            return _privacy_pack(
                self,
                "telemetry",
                "Survey on",
                "Local models do not train on data; cloud models depend on Ollama account settings.",
                "Usage survey flag is enabled in db.sqlite (survey=1).",
                "https://ollama.com/settings",
                "Ollama Settings",
                details,
                can_disable_telemetry=True,
                disable_hint="Sets survey = 0 in Ollama db.sqlite (backed up first).",
            )
        if air and not is_cloud:
            return _privacy_pack(
                self,
                "private",
                "Local only",
                "Airplane mode is on — requests stay strictly on local models.",
                "Survey off, websearch=" + ("on" if websearch else "off"),
                None,
                None,
                details,
            )
        if is_cloud:
            return _privacy_pack(
                self,
                "account",
                "Cloud model active",
                "Cloud-routed Ollama model selected — check Ollama account data controls.",
                "Survey off",
                "https://ollama.com/settings",
                "Ollama Settings",
                details,
            )
        return _privacy_pack(
            self,
            "private",
            "Local models",
            "Runs locally on-device; websearch/cloud features are controlled per setting.",
            "Survey off",
            "https://ollama.com/settings",
            "Ollama Settings",
            details,
        )

    def disable_telemetry(self):
        row, err = self._read_settings_row()
        if err or not isinstance(row, dict):
            raise ValueError(f"cannot read {self.db_file}: {err}")
        if not row.get("survey"):
            return 0
        self._backup_settings_row(row)
        conn = sqlite3.connect(str(self.db_file), timeout=5.0)
        try:
            conn.execute("UPDATE settings SET survey = 0 WHERE id = 1")
            conn.commit()
            return 1
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def settings_info(self):
        row, err = self._read_settings_row()
        editable = (err is None) and isinstance(row, dict)
        controls = []
        mode_sum = "default"
        sb_sum = "local"
        if isinstance(row, dict):
            mode_sum = "local-only" if row.get("airplane_mode") else ("exposed" if row.get("expose") else ("agent" if row.get("agent") else "local"))
            sb_sum = "exposed (0.0.0.0)" if row.get("expose") else ("browser on" if row.get("browser") else "localhost only")
            for key, (label, warn) in _OLLAMA_BOOL_COLS.items():
                if key in row:
                    controls.append({
                        "key": key,
                        "label": label,
                        "type": "bool",
                        "value": bool(row[key]),
                        "warn": list(warn),
                    })
        return _settings_pack(mode_sum, sb_sum, editable=editable, controls=controls)

    def set_setting(self, key: str, value):
        safe_col = _OLLAMA_SAFE_SQL_COLS.get(key)
        if not safe_col:
            raise ValueError(f"unknown Ollama setting: {key}")
        if not isinstance(value, bool):
            raise ValueError(f"{key} must be boolean")
        row, err = self._read_settings_row()
        if err or not isinstance(row, dict):
            raise ValueError(f"cannot read {self.db_file}: {err}")
        if key not in row:
            raise KeyError(f"column {key} missing in Ollama settings table")
        self._backup_settings_row(row)
        conn = sqlite3.connect(str(self.db_file), timeout=5.0)
        try:
            conn.execute(f"UPDATE settings SET {safe_col} = ? WHERE id = 1", (1 if value else 0,))
            conn.commit()
            return 1
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def config_paths(self) -> list[Path]:
        paths = [self.root]
        dbp = self.db_file.parent
        if dbp.name.lower() == "ollama" and dbp != self.root:
            paths.append(dbp)
        return paths

    def _install_plan(self):
        return _desktop_install_plan(
            self,
            mac_app="Ollama",
            cli_name="ollama",
            config_dir=self.db_file.parent if self.db_file.parent.exists() else self.root,
            running=proc_running(("ollama", "Ollama", "ollama app")),
            brew_cask="ollama",
            brew_formula="ollama",
            winget_id="Ollama.Ollama",
            download_url="https://ollama.com/download",
        )

    def install_info(self):
        return self._install_plan()[0]

    def install(self):
        pack, install_argv, _ = self._install_plan()
        return _exec_cli_install(self, pack, install_argv)

    def uninstall(self):
        pack, _, uninst_argv = self._install_plan()
        return _exec_cli_uninstall(self, pack, uninst_argv, [], ())


class OMLXTool:
    id = "omlx"
    name = "oMLX"
    _cli_name = "omlx"

    def __init__(self, home: Path, backups: Backups):
        self.home = home
        self.backups = backups
        self.root = home / ".omlx"
        self.settings_file = self.root / "settings.json"
        self.stats_file = self.root / "stats.json"
        self.known_files: set[str] = set()
        self.known_paths: set[str] = set()

    def _model_dirs(self, cfg: dict | None) -> list[str]:
        dirs: list[str] = []
        if isinstance(cfg, dict) and isinstance(cfg.get("model"), dict):
            m = cfg["model"]
            if isinstance(m.get("model_dirs"), list):
                for d in m["model_dirs"]:
                    if isinstance(d, str) and d and d not in dirs:
                        dirs.append(d)
            if isinstance(m.get("model_dir"), str) and m["model_dir"] and m["model_dir"] not in dirs:
                dirs.append(m["model_dir"])
        if not dirs and (self.root / "models").is_dir():
            dirs.append(str(self.root / "models"))
        return dirs

    def scan(self):
        self.known_files = set()
        self.known_paths = set()
        cfg, err = load_json(self.settings_file)
        dirs = self._model_dirs(cfg)
        projects = []
        for d in dirs:
            self.known_paths.add(d)
            projects.append({
                "path": d,
                "exists": Path(d).is_dir(),
                "trusted": True,
                "trustLabel": "model dir",
                "wide": is_wide(d, self.home),
                "source": "models",
                "forgettable": False,
                "legacy": [],
                "files": [],
            })

        globals_ = []
        srv = cfg.get("server") if isinstance(cfg, dict) and isinstance(cfg.get("server"), dict) else {}
        mcp = cfg.get("mcp") if isinstance(cfg, dict) and isinstance(cfg.get("mcp"), dict) else {}
        cc = cfg.get("claude_code") if isinstance(cfg, dict) and isinstance(cfg.get("claude_code"), dict) else {}
        usage_cfg = cfg.get("usage") if isinstance(cfg, dict) and isinstance(cfg.get("usage"), dict) else {}
        host = srv.get("host") if isinstance(srv.get("host"), str) else "127.0.0.1"
        port = srv.get("port")
        cors = srv.get("cors_origins") if isinstance(srv.get("cors_origins"), list) else []
        expose_tools = bool(mcp.get("expose_tools", False))
        cc_mode = cc.get("mode") if isinstance(cc.get("mode"), str) else None
        if self.settings_file.is_file() or err is not None:
            summary = [
                f"server.host = {host}" + (f":{port}" if port else ""),
                f"cors_origins = {json.dumps(cors, ensure_ascii=False)}",
                f"mcp.expose_tools = {expose_tools}",
            ]
            if cc_mode:
                summary.append(f"claude_code.mode = {cc_mode}")
            if "usage_history" in usage_cfg:
                summary.append(f"usage.usage_history = {bool(usage_cfg.get('usage_history'))}")
            globals_.append(file_entry(self.settings_file, "user settings", {"settings": summary}, err, set()))

        running = proc_running(("oMLX", "omlx"))
        warnings = []
        if err:
            warnings.append(f"Cannot parse {self.settings_file.name}: {err}")
        if host not in ("127.0.0.1", "localhost", "::1"):
            warnings.append(f"oMLX server.host is {host} (exposed beyond localhost).")
        if "*" in cors:
            warnings.append('oMLX server.cors_origins includes "*" (allows any browser origin).')
        if running:
            warnings.append("oMLX is running. Restart or reload settings if changes are needed.")
        mode = f"{host}:{port}" if port else (host if isinstance(cfg, dict) else None)
        return ClaudeTool._pack(self, projects, globals_, warnings, str(self.settings_file), running, mode)

    def untrust(self, path):
        raise ValueError("oMLX model directories are managed in Settings")

    def forget(self, paths):
        raise ValueError("oMLX model directories are managed in Settings")

    def missing(self):
        return []

    def remove_rule(self, file, kind, rule):
        raise ValueError("oMLX settings have no separate rule list; use Settings & Permissions controls")

    def usage(self):
        if not self.root.is_dir():
            return _usage_pack(self, "unavailable", "~/.omlx", note="No ~/.omlx directory found.")
        cfg, _ = load_json(self.settings_file)
        dirs = self._model_dirs(cfg)
        n_models = 0
        for d in dirs:
            dp = Path(d)
            if dp.is_dir():
                try:
                    n_models += sum(1 for c in dp.iterdir() if c.is_dir() and not c.name.startswith("."))
                except OSError:
                    pass
        srv = cfg.get("server") if isinstance(cfg, dict) and isinstance(cfg.get("server"), dict) else {}
        cc = cfg.get("claude_code") if isinstance(cfg, dict) and isinstance(cfg.get("claude_code"), dict) else {}
        stats = [{"label": "Local models", "value": str(n_models)}]
        if srv.get("host") and srv.get("port"):
            stats.append({"label": "Server", "value": f"{srv['host']}:{srv['port']}"})
        if isinstance(cc.get("mode"), str) and cc["mode"]:
            stats.append({"label": "Claude mode", "value": cc["mode"]})
        return _usage_pack(self, "local", "oMLX local server", note="On-device Apple Silicon MLX inference.", stats=stats)

    def version_info(self):
        installed, err = _mac_app_version("oMLX", self.home) if sys.platform == "darwin" else (None, None)
        if not installed:
            cli = _find_cli("omlx", self.home)
            if cli:
                installed, err = _run_cli_version(cli)
        if not installed:
            return _version_pack(self, None, None, False, "oMLX", can_update=False, note=err or "oMLX not found.")
        return _version_pack(self, installed, None, False, "oMLX.app", can_update=False, note="Updates managed inside oMLX.app.")

    def update(self):
        raise RuntimeError("oMLX manages its own updates inside oMLX.app.")

    def privacy(self):
        cfg, _ = load_json(self.settings_file)
        cc = cfg.get("claude_code") if isinstance(cfg, dict) and isinstance(cfg.get("claude_code"), dict) else {}
        srv = cfg.get("server") if isinstance(cfg, dict) and isinstance(cfg.get("server"), dict) else {}
        uh = cfg.get("usage") if isinstance(cfg, dict) and isinstance(cfg.get("usage"), dict) else {}
        cc_mode = cc.get("mode") if isinstance(cc.get("mode"), str) else "local"
        host = srv.get("host") if isinstance(srv.get("host"), str) else "127.0.0.1"
        details = [f"server.host={host}", f"claude_code.mode={cc_mode}", f"usage_history={bool(uh.get('usage_history', True))}"]
        if cc_mode == "cloud":
            return _privacy_pack(
                self,
                "account",
                "Cloud routing",
                "claude_code.mode is set to cloud (local MLX models themselves run offline).",
                "Local usage_history only; no oMLX cloud telemetry",
                None,
                None,
                details,
            )
        return _privacy_pack(
            self,
            "private",
            "Local MLX",
            "On-device Apple Silicon inference — prompts stay local.",
            "Local usage_history only; no external telemetry",
            None,
            None,
            details,
        )

    def settings_info(self):
        cfg, err = load_json(self.settings_file)
        editable = err is None and (cfg is None or isinstance(cfg, dict))
        cfg = cfg if isinstance(cfg, dict) else {}
        srv = cfg.get("server") if isinstance(cfg.get("server"), dict) else {}
        mcp = cfg.get("mcp") if isinstance(cfg.get("mcp"), dict) else {}
        cc = cfg.get("claude_code") if isinstance(cfg.get("claude_code"), dict) else {}
        uh = cfg.get("usage") if isinstance(cfg.get("usage"), dict) else {}
        host = srv.get("host") if isinstance(srv.get("host"), str) else "127.0.0.1"
        expose_tools = bool(mcp.get("expose_tools", True))
        cc_mode = cc.get("mode") if isinstance(cc.get("mode"), str) else "local"
        uh_on = bool(uh.get("usage_history", True))
        controls = [
            {
                "key": "server.host",
                "label": "Server bind host",
                "type": "select",
                "value": host if host in ("127.0.0.1", "0.0.0.0") else "127.0.0.1",
                "options": ["127.0.0.1", "0.0.0.0"],
                "warn": ["0.0.0.0"],
            },
            {
                "key": "mcp.expose_tools",
                "label": "Expose MCP tools",
                "type": "bool",
                "value": expose_tools,
                "warn": [True],
            },
            {
                "key": "claude_code.mode",
                "label": "Claude Code routing",
                "type": "select",
                "value": cc_mode if cc_mode in ("local", "cloud") else "local",
                "options": ["local", "cloud"],
                "warn": ["cloud"],
            },
            {
                "key": "usage.usage_history",
                "label": "Record local usage history",
                "type": "bool",
                "value": uh_on,
                "warn": [],
            },
        ]
        return _settings_pack(cc_mode, host, editable=editable, controls=controls if editable else [])

    def set_setting(self, key: str, value):
        if self.settings_file.is_file():
            data, err = load_json(self.settings_file)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {err}")
        else:
            data = {}
        if key == "server.host":
            if value not in ("127.0.0.1", "0.0.0.0"):
                raise ValueError(f"invalid server.host: {value}")
            srv = data.setdefault("server", {})
            if not isinstance(srv, dict):
                raise ValueError("server is not an object")
            srv["host"] = value
        elif key == "mcp.expose_tools":
            if not isinstance(value, bool):
                raise ValueError("mcp.expose_tools must be boolean")
            mcp = data.setdefault("mcp", {})
            if not isinstance(mcp, dict):
                raise ValueError("mcp is not an object")
            mcp["expose_tools"] = value
        elif key == "claude_code.mode":
            if value not in ("local", "cloud"):
                raise ValueError(f"invalid claude_code.mode: {value}")
            cc = data.setdefault("claude_code", {})
            if not isinstance(cc, dict):
                raise ValueError("claude_code is not an object")
            cc["mode"] = value
        elif key == "usage.usage_history":
            if not isinstance(value, bool):
                raise ValueError("usage.usage_history must be boolean")
            uh = data.setdefault("usage", {})
            if not isinstance(uh, dict):
                raise ValueError("usage is not an object")
            uh["usage_history"] = value
        else:
            raise ValueError(f"unknown oMLX setting: {key}")
        self.backups.write_json(self.settings_file, data, 0o600)
        return 1

    def config_paths(self) -> list[Path]:
        return [self.root]

    def _install_plan(self):
        return _desktop_install_plan(
            self,
            mac_app="oMLX",
            cli_name="omlx",
            config_dir=self.root,
            running=proc_running(("oMLX", "omlx")),
            download_url="https://github.com/jundot/omlx/releases",
            mac_only_note="oMLX is a macOS Apple Silicon app.",
        )

    def install_info(self):
        return self._install_plan()[0]

    def install(self):
        pack, install_argv, _ = self._install_plan()
        return _exec_cli_install(self, pack, install_argv)

    def uninstall(self):
        pack, _, uninst_argv = self._install_plan()
        return _exec_cli_uninstall(self, pack, uninst_argv, [], ())


class GeminiCLITool:
    id = "gemini"
    name = "Gemini CLI"
    _cli_name = "gemini"

    def __init__(self, home: Path, backups: Backups):
        self.home = home
        self.backups = backups
        self.root = home / ".gemini"
        self.settings_file = self.root / "settings.json"
        self.trusted_file = self.root / "trustedFolders.json"
        self.known_files: set[str] = set()
        self.known_paths: set[str] = set()

    def _read_trust_entries(self):
        data, err = load_json(self.trusted_file)
        entries: list[tuple[str, bool | None, str]] = []
        if isinstance(data, dict):
            tf_list = data.get("trustedFolders")
            if isinstance(tf_list, list):
                for p in tf_list:
                    if isinstance(p, str) and p:
                        entries.append((p, True, "trusted"))
            else:
                for p, status in data.items():
                    if not isinstance(p, str) or not p:
                        continue
                    if isinstance(status, str):
                        up = status.upper()
                        if up in ("TRUST_FOLDER", "TRUST_PARENT"):
                            entries.append((p, True, status.lower().replace("_", " ")))
                        elif up == "DO_NOT_TRUST":
                            entries.append((p, False, "do not trust"))
                        else:
                            entries.append((p, None, status))
                    elif status is True:
                        entries.append((p, True, "trusted"))
                    elif status is False:
                        entries.append((p, False, "do not trust"))
        return entries, err

    def scan(self):
        self.known_files = set()
        self.known_paths = set()
        entries, terr = self._read_trust_entries()
        projects = []
        seen = set()
        for path, trusted, label in entries:
            if path in seen:
                continue
            seen.add(path)
            self.known_paths.add(path)
            p = Path(path)
            projects.append({
                "path": path,
                "exists": p.is_dir(),
                "trusted": trusted,
                "trustLabel": label,
                "wide": is_wide(path, self.home),
                "source": "record",
                "forgettable": True,
                "legacy": [],
                "files": [],
            })

        globals_ = []
        pure, serr_pure = load_json(self.settings_file)
        editable = serr_pure is None and (pure is None or isinstance(pure, dict))
        cfg = pure if editable else load_jsonc(self.settings_file)[0]
        serr = None if editable else load_jsonc(self.settings_file)[1]
        tools_cfg = cfg.get("tools") if isinstance(cfg, dict) and isinstance(cfg.get("tools"), dict) else {}
        sec_cfg = cfg.get("security") if isinstance(cfg, dict) and isinstance(cfg.get("security"), dict) else {}
        gen_cfg = cfg.get("general") if isinstance(cfg, dict) and isinstance(cfg.get("general"), dict) else {}
        rules = {}
        allowed = rule_list(tools_cfg.get("allowed"))
        excluded = rule_list(tools_cfg.get("exclude"))
        if allowed:
            rules["allow"] = allowed
        if excluded:
            rules["deny"] = excluded
        if editable and rules and self.settings_file.is_file():
            self.known_files.add(str(self.settings_file))
        if rules or serr is not None:
            globals_.append(file_entry(self.settings_file, "user", rules, serr, (set(GEMINI_KINDS) & set(rules)) if editable else set()))

        running = proc_running(("gemini",))
        warnings = []
        if terr:
            warnings.append(f"Cannot parse {self.trusted_file.name}: {terr}")
        if serr:
            warnings.append(f"Cannot parse {self.settings_file.name}: {serr}")
        ft_cfg = sec_cfg.get("folderTrust") if isinstance(sec_cfg.get("folderTrust"), dict) else {}
        if isinstance(cfg, dict) and ft_cfg.get("enabled") is False:
            warnings.append("Gemini CLI security.folderTrust.enabled is false.")
        ap_mode = gen_cfg.get("defaultApprovalMode") if isinstance(gen_cfg.get("defaultApprovalMode"), str) else "default"
        if ap_mode in ("yolo", "auto_edit"):
            warnings.append(f"Gemini CLI defaultApprovalMode is {ap_mode}.")
        wide = [pr["path"] for pr in projects if pr["wide"] and pr["trusted"]]
        if wide:
            warnings.append("Gemini CLI trusts a wide folder (" + ", ".join(wide) + ").")
        if running:
            warnings.append("Gemini CLI is running and may update ~/.gemini files.")

        return ClaudeTool._pack(self, projects, globals_, warnings, str(self.settings_file), running, ap_mode)

    def untrust(self, path):
        if path not in self.known_paths:
            raise PermissionError("path not in last scan")
        return self.forget([path])

    def forget(self, paths):
        targets = {p for p in paths if p in self.known_paths}
        if not targets or not self.trusted_file.is_file():
            return 0
        data, err = load_json(self.trusted_file)
        if err or not isinstance(data, dict):
            raise ValueError(f"cannot parse {self.trusted_file}: {err}")
        removed = 0
        tf_list = data.get("trustedFolders")
        if isinstance(tf_list, list):
            kept = [p for p in tf_list if p not in targets]
            removed = len(tf_list) - len(kept)
            if removed:
                data["trustedFolders"] = kept
        else:
            for p in targets:
                if p in data:
                    data.pop(p, None)
                    removed += 1
        if removed:
            self.backups.write_json(self.trusted_file, data, 0o600)
        return removed

    def missing(self):
        entries, err = self._read_trust_entries()
        if err:
            return []
        return [p for p, _, _ in entries if not Path(p).is_dir()]

    def remove_rule(self, file, kind, rule):
        if file not in self.known_files:
            raise PermissionError("file not in last scan")
        if kind not in GEMINI_KINDS:
            raise ValueError("bad kind")
        f = Path(file)
        data, err = load_json(f)
        if err or not isinstance(data, dict):
            raise ValueError(f"cannot parse {file}: {err}")
        tkey = "allowed" if kind == "allow" else "exclude"
        tools_cfg = data.get("tools")
        if not isinstance(tools_cfg, dict) or not isinstance(tools_cfg.get(tkey), list) or rule not in tools_cfg[tkey]:
            raise KeyError(rule)
        tools_cfg[tkey].remove(rule)
        if not tools_cfg[tkey]:
            tools_cfg.pop(tkey, None)
        self.backups.write_json(f, data)
        return 1

    def add_rule(self, kind: str, rule: str):
        if kind not in GEMINI_KINDS:
            raise ValueError("bad kind")
        rule = str(rule or "").strip()
        if not rule:
            raise ValueError("rule cannot be empty")
        if self.settings_file.is_file():
            data, err = load_json(self.settings_file)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {err}")
        else:
            data = {}
        tools_cfg = data.setdefault("tools", {})
        if not isinstance(tools_cfg, dict):
            raise ValueError("tools is not an object")
        tkey = "allowed" if kind == "allow" else "exclude"
        items = tools_cfg.setdefault(tkey, [])
        if not isinstance(items, list):
            raise ValueError(f"tools.{tkey} is not a list")
        if rule not in items:
            items.append(rule)
        self.backups.write_json(self.settings_file, data)
        return 1

    def usage(self):
        entries, _ = self._read_trust_entries()
        cfg, _ = load_jsonc(self.settings_file)
        cfg = cfg if isinstance(cfg, dict) else {}
        gen = cfg.get("general") if isinstance(cfg.get("general"), dict) else {}
        stats = []
        if entries:
            stats.append({"label": "Trusted folders", "value": str(sum(1 for _, t, _ in entries if t))})
        if isinstance(gen.get("defaultApprovalMode"), str):
            stats.append({"label": "Approval", "value": gen["defaultApprovalMode"]})
        if isinstance(cfg.get("model"), dict) and isinstance(cfg["model"].get("name"), str):
            stats.append({"label": "Model", "value": cfg["model"]["name"]})
        if not stats and not self.settings_file.is_file():
            return _usage_pack(self, "unavailable", "~/.gemini/settings.json", note="No Gemini CLI config found.")
        return _usage_pack(self, "local", "Gemini CLI config", note="Folder trust & approval configuration.", stats=stats)

    def version_info(self):
        cli = _find_cli("gemini", self.home)
        if not cli:
            return _version_pack(self, None, None, False, "gemini", can_update=False, note="gemini CLI not found.")
        installed, ierr = _run_cli_version(cli)
        latest, lerr = _fetch_npm_latest("@google/gemini-cli")
        avail = _version_lt(installed, latest)
        note = f"Check failed: {lerr}" if lerr else (ierr if not installed else None)
        return _version_pack(self, installed, latest, avail, "npm (@google/gemini-cli)", note=note, update_cmd="npm install -g @google/gemini-cli")

    def update(self):
        cli = _find_cli("gemini", self.home)
        if not cli:
            raise FileNotFoundError("gemini CLI not found")
        pm = _detect_pkg_managers(self.home)
        method, _, _ = _detect_install_method(cli, self.home, npm_pkg="@google/gemini-cli", brew_formula="gemini-cli")
        if method == "brew" and pm.get("brew"):
            return _run_update_cmd(self, [pm["brew"], "upgrade", "gemini-cli"])
        if pm.get("npm"):
            return _run_update_cmd(self, [pm["npm"], "install", "-g", "@google/gemini-cli"])
        raise RuntimeError("No npm or brew package manager found to update Gemini CLI.")

    def privacy(self):
        cfg, _ = load_jsonc(self.settings_file)
        cfg = cfg if isinstance(cfg, dict) else {}
        usage_stats = cfg.get("usageStatisticsEnabled")
        telem_off = usage_stats is False
        _, pure_err = load_json(self.settings_file)
        can_disable = (not telem_off) and (pure_err is None)
        details = [f"usageStatisticsEnabled={usage_stats if usage_stats is not None else 'true (default)'}"]
        return _privacy_pack(
            self,
            "account" if telem_off else "telemetry",
            "Check account" if telem_off else "Telemetry on",
            "Model data controls depend on your Google account / API tier.",
            "Usage statistics disabled locally" if telem_off else "Usage statistics enabled (default — set usageStatisticsEnabled: false)",
            "https://myactivity.google.com/",
            "Google Privacy",
            details,
            can_disable,
            'Sets "usageStatisticsEnabled": false in ~/.gemini/settings.json (backed up first).' if can_disable else None,
        )

    def disable_telemetry(self):
        if self.settings_file.is_file():
            data, err = load_json(self.settings_file)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {err}")
        else:
            data = {}
        data["usageStatisticsEnabled"] = False
        self.backups.write_json(self.settings_file, data)
        return 1

    def settings_info(self):
        pure, err = load_json(self.settings_file)
        editable = err is None and (pure is None or isinstance(pure, dict))
        cfg = pure if editable else load_jsonc(self.settings_file)[0]
        cfg = cfg if isinstance(cfg, dict) else {}
        gen = cfg.get("general") if isinstance(cfg.get("general"), dict) else {}
        sec = cfg.get("security") if isinstance(cfg.get("security"), dict) else {}
        ft = sec.get("folderTrust") if isinstance(sec.get("folderTrust"), dict) else {}
        tools_cfg = cfg.get("tools") if isinstance(cfg.get("tools"), dict) else {}
        ap_mode = gen.get("defaultApprovalMode") if isinstance(gen.get("defaultApprovalMode"), str) else "default"
        ft_on = bool(ft.get("enabled", False))
        sb_raw = tools_cfg.get("sandbox")
        sb_on = bool(sb_raw)
        usage_on = cfg.get("usageStatisticsEnabled") is not False
        controls = [
            {
                "key": "general.defaultApprovalMode",
                "label": "Default approval mode",
                "type": "select",
                "value": ap_mode if ap_mode in ("default", "auto_edit", "plan") else "default",
                "options": ["default", "auto_edit", "plan"],
                "warn": ["auto_edit"],
            },
            {
                "key": "security.folderTrust.enabled",
                "label": "Folder trust enabled",
                "type": "bool",
                "value": ft_on,
                "warn": [False],
            },
            {
                "key": "tools.sandbox",
                "label": "Tool sandbox enabled",
                "type": "bool",
                "value": sb_on,
                "warn": [False],
            },
            {
                "key": "usageStatisticsEnabled",
                "label": "Usage statistics telemetry",
                "type": "bool",
                "value": usage_on,
                "warn": [True],
            },
        ]
        return _settings_pack(
            ap_mode,
            "sandbox on" if sb_on else "sandbox off",
            editable=editable,
            controls=controls if editable else [],
            add_rule_kinds=GEMINI_KINDS if editable else [],
            rule_placeholder="e.g. run_shell_command(git status)",
        )

    def set_setting(self, key: str, value):
        if self.settings_file.is_file():
            data, err = load_json(self.settings_file)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {err}")
        else:
            data = {}
        if key == "general.defaultApprovalMode":
            if value not in ("default", "auto_edit", "plan"):
                raise ValueError(f"invalid defaultApprovalMode: {value}")
            gen = data.setdefault("general", {})
            if not isinstance(gen, dict):
                raise ValueError("general is not an object")
            gen["defaultApprovalMode"] = value
        elif key == "security.folderTrust.enabled":
            if not isinstance(value, bool):
                raise ValueError("security.folderTrust.enabled must be boolean")
            sec = data.setdefault("security", {})
            if not isinstance(sec, dict):
                raise ValueError("security is not an object")
            ft = sec.setdefault("folderTrust", {})
            if not isinstance(ft, dict):
                raise ValueError("security.folderTrust is not an object")
            ft["enabled"] = value
        elif key == "tools.sandbox":
            if not isinstance(value, bool):
                raise ValueError("tools.sandbox must be boolean")
            tools_cfg = data.setdefault("tools", {})
            if not isinstance(tools_cfg, dict):
                raise ValueError("tools is not an object")
            tools_cfg["sandbox"] = value
        elif key == "usageStatisticsEnabled":
            if not isinstance(value, bool):
                raise ValueError("usageStatisticsEnabled must be boolean")
            data["usageStatisticsEnabled"] = value
        else:
            raise ValueError(f"unknown Gemini CLI setting: {key}")
        self.backups.write_json(self.settings_file, data)
        return 1

    def config_paths(self) -> list[Path]:
        # Only remove Gemini CLI config files — never touch ~/.gemini/antigravity-cli.
        return [self.settings_file, self.trusted_file]

    def _install_plan(self):
        return _cli_install_plan(
            self,
            "gemini",
            self.settings_file,
            proc_running(("gemini",)),
            npm_pkg="@google/gemini-cli",
            brew_formula="gemini-cli",
            native_roots=((".local", "bin"),),
            install_order=("npm", "brew"),
        )

    def install_info(self):
        return self._install_plan()[0]

    def install(self):
        pack, install_argv, _, _, _ = self._install_plan()
        return _exec_cli_install(self, pack, install_argv)

    def uninstall(self):
        pack, _, uninst_argv, native_paths, native_roots = self._install_plan()
        return _exec_cli_uninstall(self, pack, uninst_argv, native_paths, native_roots)


class CursorTool:
    id = "cursor"
    name = "Cursor"
    _cli_name = "cursor"

    def __init__(self, home: Path, backups: Backups):
        self.home = home
        self.backups = backups
        self.cursor_dir = home / ".cursor"
        self.mcp_file = self.cursor_dir / "mcp.json"
        if sys.platform == "win32":
            appdata = os.environ.get("APPDATA") if home == Path.home() else None
            self.user_dir = (Path(appdata) / "Cursor" / "User") if appdata else (home / "AppData" / "Roaming" / "Cursor" / "User")
        elif sys.platform == "darwin":
            self.user_dir = home / "Library" / "Application Support" / "Cursor" / "User"
        else:
            self.user_dir = home / ".config" / "Cursor" / "User"
        self.trust_db = self.user_dir / "globalStorage" / "state.vscdb"
        self.settings_file = self.user_dir / "settings.json"
        self.known_files: set[str] = set()
        self.known_paths: set[str] = set()

    def _read_trust_model(self):
        if not self.trust_db.is_file():
            return [], None
        conn = None
        try:
            conn = _sqlite_ro(self.trust_db, timeout=2.0)
            row = conn.execute("SELECT value FROM ItemTable WHERE key = 'content.trust.model.key'").fetchone()
            if not row or row[0] is None:
                return [], None
            raw = row[0].decode("utf-8", "replace") if isinstance(row[0], bytes) else str(row[0])
            data = json.loads(raw)
            items = data.get("uriTrustInfo") if isinstance(data, dict) else []
            return ([x for x in items if isinstance(x, dict)] if isinstance(items, list) else []), None
        except (sqlite3.Error, json.JSONDecodeError) as e:
            return [], str(e)
        finally:
            if conn is not None:
                conn.close()

    def scan(self):
        self.known_files = set()
        self.known_paths = set()
        items, db_err = self._read_trust_model()
        projects = []
        seen = set()
        for item in items:
            if item.get("trusted") is not True:
                continue
            path, is_remote = _uri_key_from_item(item)
            if not path or path in seen:
                continue
            seen.add(path)
            self.known_paths.add(path)
            exists = True if is_remote else Path(path).is_dir()
            projects.append({
                "path": path,
                "exists": exists,
                "trusted": True,
                "trustLabel": "trusted (remote)" if is_remote else "trusted",
                "wide": False if is_remote else is_wide(path, self.home),
                "source": "remote" if is_remote else "record",
                "forgettable": True,
                "legacy": [],
                "files": [],
            })

        globals_ = []
        trust_disabled = False
        if self.settings_file.is_file():
            cfg, serr = load_jsonc(self.settings_file)
            s_rules = {}
            if isinstance(cfg, dict):
                t_items = [f"{k} = {json.dumps(cfg[k], ensure_ascii=False)}" for k in sorted(cfg) if k.startswith("security.workspace.trust.")]
                if t_items:
                    s_rules["trust"] = t_items
                trust_disabled = cfg.get("security.workspace.trust.enabled") is False
            if s_rules or serr is not None:
                globals_.append(file_entry(self.settings_file, "user settings", s_rules, serr, set()))
        m_entry = _mcp_json_entry(self.mcp_file, self.known_files)
        if m_entry:
            globals_.append(m_entry)

        running = proc_running(("Cursor.exe",)) if sys.platform == "win32" else proc_running((), ("Cursor.app/Contents/MacOS/Cursor",))
        warnings = []
        if db_err:
            warnings.append(f"Cannot read {self.trust_db.name}: {db_err}")
        if trust_disabled:
            warnings.append("Cursor Workspace Trust is disabled globally (security.workspace.trust.enabled = false).")
        wide = [p["path"] for p in projects if p["wide"] and p["trusted"]]
        if wide:
            warnings.append("Cursor trusts a wide folder (" + ", ".join(wide) + ").")
        if running:
            warnings.append("Cursor is running and may overwrite state.vscdb on exit.")
        return ClaudeTool._pack(self, projects, globals_, warnings, str(self.trust_db), running, None)

    def untrust(self, path):
        if path not in self.known_paths:
            raise PermissionError("path not in last scan")
        return self.forget([path])

    def forget(self, paths):
        targets = {p for p in paths if p in self.known_paths}
        if not targets or not self.trust_db.is_file():
            return 0
        conn = sqlite3.connect(str(self.trust_db), timeout=5.0)
        try:
            row = conn.execute("SELECT value FROM ItemTable WHERE key = 'content.trust.model.key'").fetchone()
            if not row or row[0] is None:
                return 0
            raw = row[0].decode("utf-8", "replace") if isinstance(row[0], bytes) else str(row[0])
            data = json.loads(raw)
            infos = data.get("uriTrustInfo") if isinstance(data, dict) else None
            if not isinstance(infos, list):
                return 0
            kept = []
            removed = []
            for item in infos:
                if isinstance(item, dict) and _uri_key_from_item(item)[0] in targets:
                    removed.append(item)
                else:
                    kept.append(item)
            if not removed:
                return 0
            stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 10**6:06d}"
            self.backups.write_json(
                self.backups.root / f"cursor_trust.{stamp}.json",
                {"db": str(self.trust_db), "removed": removed, "previous": data},
            )
            data["uriTrustInfo"] = kept
            payload = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
            conn.execute("UPDATE ItemTable SET value = ? WHERE key = 'content.trust.model.key'", (payload,))
            conn.commit()
            return len({_uri_key_from_item(item)[0] for item in removed})
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def missing(self):
        items, _ = self._read_trust_model()
        out = []
        for item in items:
            if item.get("trusted") is not True:
                continue
            path, is_remote = _uri_key_from_item(item)
            if not is_remote and path and path not in out and not Path(path).is_dir():
                out.append(path)
        return out

    def remove_rule(self, file, kind, rule):
        if file not in self.known_files:
            raise PermissionError("file not in last scan")
        if kind != "mcpServers":
            raise ValueError("bad kind")
        return _remove_mcp_server(Path(file), rule, self.backups)

    def usage(self):
        items, _ = self._read_trust_model()
        trusted_n = sum(1 for item in items if isinstance(item, dict) and item.get("trusted") is True)
        mcp_data, _ = load_jsonc(self.mcp_file)
        mcp_n = len(mcp_data.get("mcpServers")) if isinstance(mcp_data, dict) and isinstance(mcp_data.get("mcpServers"), dict) else 0
        stats = []
        if trusted_n or self.trust_db.is_file():
            stats.append({"label": "Trusted folders", "value": str(trusted_n)})
        if mcp_n or self.mcp_file.is_file():
            stats.append({"label": "MCP servers", "value": str(mcp_n)})
        if not stats:
            return _usage_pack(self, "unavailable", "Cursor storage", note="No Cursor config or storage found.")
        return _usage_pack(self, "local", "Cursor storage", note="IDE workspace trust & MCP server count.", stats=stats)

    def version_info(self):
        installed = None
        ierr = None
        if sys.platform == "darwin":
            installed, ierr = _mac_app_version("Cursor", self.home)
        elif sys.platform == "win32":
            exe = _win_app_exe("cursor")
            if exe:
                pkg = Path(exe).parent / "resources" / "app" / "package.json"
                data, err = load_json(pkg)
                if isinstance(data, dict):
                    installed, _ = _parse_semver(data.get("version"))
                elif err:
                    ierr = err
        if not installed:
            cli = _find_cli("cursor", self.home)
            if cli:
                installed, ierr = _run_cli_version(cli)
        if not installed:
            return _version_pack(self, None, None, False, "Cursor", can_update=False, note=ierr or "Cursor not found.")
        return _version_pack(self, installed, None, False, "Cursor.app", can_update=False, note="Updates managed inside Cursor.")

    def update(self):
        raise RuntimeError("Cursor manages its own updates.")

    def privacy(self):
        scfg, _ = load_jsonc(self.settings_file)
        tl = scfg.get("telemetry.telemetryLevel") if isinstance(scfg, dict) else None
        telem_off = tl == "off"
        _, serr_pure = load_json(self.settings_file)
        can_disable = (not telem_off) and (serr_pure is None)
        return _privacy_pack(
            self,
            "account" if telem_off else "telemetry",
            "Check account" if telem_off else "Telemetry on",
            "Account setting — manage Privacy Mode inside Cursor Settings.",
            "Disabled locally (telemetryLevel=off)" if telem_off else f"telemetryLevel={tl or 'all (default)'}",
            "https://www.cursor.com/settings",
            "Cursor Privacy",
            [f"telemetry.telemetryLevel={tl or 'all (default)'}"],
            can_disable,
            'Sets "telemetry.telemetryLevel": "off" in Cursor User/settings.json (backed up first).' if can_disable else None,
        )

    def disable_telemetry(self):
        if self.settings_file.is_file():
            data, err = load_json(self.settings_file)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {err}")
        else:
            data = {}
        data["telemetry.telemetryLevel"] = "off"
        self.backups.write_json(self.settings_file, data)
        return 1

    def settings_info(self):
        _, serr_pure = load_json(self.settings_file)
        editable = serr_pure is None
        scfg, _ = load_jsonc(self.settings_file)
        scfg = scfg if isinstance(scfg, dict) else {}
        wt = scfg.get("security.workspace.trust.enabled") is not False
        tl = scfg.get("telemetry.telemetryLevel") if isinstance(scfg.get("telemetry.telemetryLevel"), str) else "all"
        controls = [
            {
                "key": "security.workspace.trust.enabled",
                "label": "Workspace Trust enabled",
                "type": "bool",
                "value": wt,
                "warn": [False],
            },
            {
                "key": "telemetry.telemetryLevel",
                "label": "Telemetry level",
                "type": "select",
                "value": tl if tl in ("off", "crash", "error", "all") else "all",
                "options": ["off", "crash", "error", "all"],
                "warn": ["all"],
            },
        ]
        return _settings_pack(
            "trust on" if wt else "trust off",
            f"telemetry {tl}",
            editable=editable,
            controls=controls if editable else [],
        )

    def set_setting(self, key: str, value):
        if self.settings_file.is_file():
            data, err = load_json(self.settings_file)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {err}")
        else:
            data = {}
        if key == "security.workspace.trust.enabled":
            if not isinstance(value, bool):
                raise ValueError("security.workspace.trust.enabled must be boolean")
            data[key] = value
        elif key == "telemetry.telemetryLevel":
            if value not in ("off", "crash", "error", "all"):
                raise ValueError(f"invalid telemetryLevel: {value}")
            data[key] = value
        else:
            raise ValueError(f"unknown Cursor setting: {key}")
        self.backups.write_json(self.settings_file, data)
        return 1

    def config_paths(self) -> list[Path]:
        return [self.user_dir, self.cursor_dir]

    def _install_plan(self):
        return _desktop_install_plan(
            self,
            mac_app="Cursor",
            cli_name="cursor",
            config_dir=self.user_dir if self.user_dir.exists() else self.cursor_dir,
            running=proc_running(("Cursor.exe",)) if sys.platform == "win32" else proc_running((), ("Cursor.app/Contents/MacOS/Cursor",)),
            brew_cask="cursor",
            winget_id="Anysphere.Cursor",
            download_url="https://cursor.com/downloads",
        )

    def install_info(self):
        return self._install_plan()[0]

    def install(self):
        pack, install_argv, _ = self._install_plan()
        return _exec_cli_install(self, pack, install_argv)

    def uninstall(self):
        pack, _, uninst_argv = self._install_plan()
        return _exec_cli_uninstall(self, pack, uninst_argv, [], ())


class LMStudioTool:
    id = "lmstudio"
    name = "LM Studio"
    _cli_name = "lms"

    def __init__(self, home: Path, backups: Backups):
        self.home = home
        self.backups = backups
        self.root = home / ".lmstudio"
        self.settings_file = self.root / "settings.json"
        self.mcp_file = self.root / "mcp.json"
        self.known_files: set[str] = set()
        self.known_paths: set[str] = set()

    def _models_dir(self, cfg: dict | None) -> str | None:
        if isinstance(cfg, dict) and isinstance(cfg.get("downloadsFolder"), str) and cfg["downloadsFolder"].strip():
            return cfg["downloadsFolder"]
        default_dir = self.root / "models"
        if default_dir.is_dir():
            return str(default_dir)
        return None

    def scan(self):
        self.known_files = set()
        self.known_paths = set()
        cfg, serr = load_jsonc(self.settings_file)
        projects = []
        mdir = self._models_dir(cfg)
        if mdir:
            self.known_paths.add(mdir)
            projects.append({
                "path": mdir,
                "exists": Path(mdir).is_dir(),
                "trusted": True,
                "trustLabel": "models dir",
                "wide": is_wide(mdir, self.home),
                "source": "models",
                "forgettable": False,
                "legacy": [],
                "files": [],
            })

        globals_ = []
        dev = cfg.get("developer") if isinstance(cfg, dict) and isinstance(cfg.get("developer"), dict) else {}
        if self.settings_file.is_file() or serr is not None:
            s_items = []
            if isinstance(cfg, dict):
                if "enableLocalService" in cfg:
                    s_items.append(f"enableLocalService = {bool(cfg.get('enableLocalService'))}")
                for k in ("serveOnLocalNetwork", "enableCORS"):
                    if k in dev:
                        s_items.append(f"developer.{k} = {bool(dev.get(k))}")
            if s_items or serr is not None:
                globals_.append(file_entry(self.settings_file, "user settings", {"settings": s_items} if s_items else {}, serr, set()))
        m_entry = _mcp_json_entry(self.mcp_file, self.known_files)
        if m_entry:
            globals_.append(m_entry)

        running = proc_running(("LM Studio", "LM Studio.exe", "lms"))
        warnings = []
        if serr:
            warnings.append(f"Cannot parse {self.settings_file.name}: {serr}")
        if dev.get("serveOnLocalNetwork") is True:
            warnings.append("LM Studio serveOnLocalNetwork is enabled (LAN access to local server).")
        if dev.get("enableCORS") is True:
            warnings.append("LM Studio enableCORS is enabled (cross-origin requests allowed).")
        if running:
            warnings.append("LM Studio is running.")
        mode = "LAN server" if dev.get("serveOnLocalNetwork") else ("localhost" if self.root.is_dir() else None)
        return ClaudeTool._pack(self, projects, globals_, warnings, str(self.settings_file), running, mode)

    def untrust(self, path):
        raise ValueError("LM Studio model directory is configured in Settings")

    def forget(self, paths):
        raise ValueError("LM Studio model directory is configured in Settings")

    def missing(self):
        return []

    def remove_rule(self, file, kind, rule):
        if file not in self.known_files:
            raise PermissionError("file not in last scan")
        if kind != "mcpServers":
            raise ValueError("bad kind")
        return _remove_mcp_server(Path(file), rule, self.backups)

    def usage(self):
        if not self.root.is_dir():
            return _usage_pack(self, "unavailable", "~/.lmstudio", note="No ~/.lmstudio directory found.")
        cfg, _ = load_jsonc(self.settings_file)
        mcp_data, _ = load_jsonc(self.mcp_file)
        mcp_n = len(mcp_data.get("mcpServers")) if isinstance(mcp_data, dict) and isinstance(mcp_data.get("mcpServers"), dict) else 0
        mdir = self._models_dir(cfg)
        m_n = 0
        if mdir and Path(mdir).is_dir():
            try:
                m_n = sum(1 for c in Path(mdir).iterdir() if c.is_dir() and not c.name.startswith("."))
            except OSError:
                pass
        stats = [
            {"label": "Models", "value": str(m_n)},
            {"label": "MCP servers", "value": str(mcp_n)},
        ]
        return _usage_pack(self, "local", "~/.lmstudio", note="Local LLM server & MCP host configuration.", stats=stats)

    def version_info(self):
        installed = None
        err = None
        if sys.platform == "darwin":
            installed, err = _mac_app_version("LM Studio", self.home)
        if not installed:
            cli = _find_cli("lms", self.home)
            if cli:
                installed, err = _run_cli_version(cli)
        if not installed:
            return _version_pack(self, None, None, False, "LM Studio", can_update=False, note=err or "LM Studio not found.")
        return _version_pack(self, installed, None, False, "LM Studio.app", can_update=False, note="Updates managed inside LM Studio.")

    def update(self):
        raise RuntimeError("LM Studio manages its own updates.")

    def privacy(self):
        cfg, _ = load_jsonc(self.settings_file)
        dev = cfg.get("developer") if isinstance(cfg, dict) and isinstance(cfg.get("developer"), dict) else {}
        lan = bool(dev.get("serveOnLocalNetwork", False))
        cors = bool(dev.get("enableCORS", False))
        details = [f"serveOnLocalNetwork={lan}", f"enableCORS={cors}"]
        return _privacy_pack(
            self,
            "private",
            "Local models",
            "Models run locally; audit MCP servers and LAN serving settings.",
            "LAN server on" if lan else "Localhost only",
            None,
            None,
            details,
        )

    def settings_info(self):
        pure, err = load_json(self.settings_file)
        editable = err is None and (pure is None or isinstance(pure, dict))
        cfg = pure if editable else load_jsonc(self.settings_file)[0]
        cfg = cfg if isinstance(cfg, dict) else {}
        dev = cfg.get("developer") if isinstance(cfg.get("developer"), dict) else {}
        local_svc = bool(cfg.get("enableLocalService", False))
        lan = bool(dev.get("serveOnLocalNetwork", False))
        cors = bool(dev.get("enableCORS", False))
        controls = [
            {
                "key": "enableLocalService",
                "label": "Local headless service",
                "type": "bool",
                "value": local_svc,
                "warn": [True],
            },
            {
                "key": "developer.serveOnLocalNetwork",
                "label": "Serve on local network (LAN)",
                "type": "bool",
                "value": lan,
                "warn": [True],
            },
            {
                "key": "developer.enableCORS",
                "label": "Enable CORS on local server",
                "type": "bool",
                "value": cors,
                "warn": [True],
            },
        ]
        return _settings_pack(
            "service on" if local_svc else "manual",
            "LAN exposed" if lan else "localhost only",
            editable=editable,
            controls=controls if editable else [],
        )

    def set_setting(self, key: str, value):
        if not isinstance(value, bool):
            raise ValueError(f"{key} must be boolean")
        if self.settings_file.is_file():
            data, err = load_json(self.settings_file)
            if err or not isinstance(data, dict):
                raise ValueError(f"cannot parse {self.settings_file}: {err}")
        else:
            data = {}
        if key == "enableLocalService":
            data[key] = value
        elif key in ("developer.serveOnLocalNetwork", "developer.enableCORS"):
            sub = key.split(".", 1)[1]
            dev = data.setdefault("developer", {})
            if not isinstance(dev, dict):
                raise ValueError("developer is not an object")
            dev[sub] = value
        else:
            raise ValueError(f"unknown LM Studio setting: {key}")
        self.backups.write_json(self.settings_file, data)
        return 1

    def config_paths(self) -> list[Path]:
        return [self.root]

    def _install_plan(self):
        return _desktop_install_plan(
            self,
            mac_app="LM Studio",
            cli_name="lms",
            config_dir=self.root,
            running=proc_running(("LM Studio", "LM Studio.exe", "lms")),
            brew_cask="lm-studio",
            winget_id="ElementLabs.LMStudio",
            download_url="https://lmstudio.ai/download",
        )

    def install_info(self):
        return self._install_plan()[0]

    def install(self):
        pack, install_argv, _ = self._install_plan()
        return _exec_cli_install(self, pack, install_argv)

    def uninstall(self):
        pack, _, uninst_argv = self._install_plan()
        return _exec_cli_uninstall(self, pack, uninst_argv, [], ())


class Monitor:
    def __init__(self, home: Path):
        self.home = home
        self.backups = Backups(home / ".ai-access-backups")
        self.tools = [
            ClaudeTool(home, self.backups),
            GrokTool(home, self.backups),
            AntigravityTool(home, self.backups),
            CodexTool(home, self.backups),
            OpenCodeTool(home, self.backups),
            VSCodeTool(home, self.backups),
            CopilotTool(home, self.backups),
            OllamaTool(home, self.backups),
            OMLXTool(home, self.backups),
            GeminiCLITool(home, self.backups),
            CursorTool(home, self.backups),
            LMStudioTool(home, self.backups),
        ]
        self.by_id = {t.id: t for t in self.tools}
        self.lock = threading.Lock()
        self.update_locks = {t.id: threading.Lock() for t in self.tools}

    def scan(self):
        with self.lock:
            return {
                "tools": [t.scan() for t in self.tools],
                "scannedAt": time.strftime("%H:%M:%S"),
                "backupDir": str(self.backups.root),
            }

    def usage(self, tool_id=None):
        tools = [self._tool(tool_id)] if tool_id else self.tools
        with ThreadPoolExecutor(max_workers=len(tools) or 1) as pool:
            items = list(pool.map(lambda t: t.usage(), tools))
        return {"tools": items, "checkedAt": time.strftime("%H:%M:%S")}

    def versions(self, tool_id=None):
        tools = [self._tool(tool_id)] if tool_id else self.tools
        with ThreadPoolExecutor(max_workers=len(tools) or 1) as pool:
            items = list(pool.map(lambda t: t.version_info(), tools))
        avail = sum(1 for x in items if x.get("updateAvailable"))
        return {"tools": items, "updatesAvailable": avail, "checkedAt": time.strftime("%H:%M:%S")}

    def privacy(self, tool_id=None):
        tools = [self._tool(tool_id)] if tool_id else self.tools
        return {"tools": [t.privacy() for t in tools], "checkedAt": time.strftime("%H:%M:%S")}

    def open_privacy(self, tool_id):
        info = self._tool(tool_id).privacy()
        url = info.get("portalUrl")
        if not isinstance(url, str) or not url.startswith("https://"):
            raise ValueError(f"No privacy portal URL for {tool_id}")
        if sys.platform == "darwin":
            subprocess.run(["open", url], check=False)
        else:
            webbrowser.open(url)
        return 1

    def disable_telemetry(self, tool_id):
        with self.lock:
            tool = self._tool(tool_id)
            fn = getattr(tool, "disable_telemetry", None)
            if fn is None:
                raise ValueError(f"{tool.name} does not have a local telemetry toggle")
            return fn()

    def set_setting(self, tool_id, key, value):
        with self.lock:
            tool = self._tool(tool_id)
            fn = getattr(tool, "set_setting", None)
            if fn is None:
                raise ValueError(f"{tool.name} does not support editable settings")
            return fn(key, value)

    def add_rule(self, tool_id, kind, rule):
        with self.lock:
            tool = self._tool(tool_id)
            fn = getattr(tool, "add_rule", None)
            if fn is None:
                raise ValueError(f"{tool.name} does not support adding global rules")
            return fn(kind, rule)

    def update_tool(self, tool_id):
        tool = self._tool(tool_id)
        lk = self.update_locks[tool.id]
        if not lk.acquire(blocking=False):
            raise RuntimeError(f"Another operation is already in progress for {tool.name}")
        try:
            return tool.update()
        finally:
            lk.release()

    def installs(self, tool_id=None):
        tools = [self._tool(tool_id)] if tool_id else self.tools
        pm = _detect_pkg_managers(self.home)
        return {
            "tools": [t.install_info() for t in tools],
            "platform": sys.platform,
            "pkgManagers": {k: bool(v) for k, v in pm.items()},
            "checkedAt": time.strftime("%H:%M:%S"),
        }

    def install_tool(self, tool_id):
        tool = self._tool(tool_id)
        lk = self.update_locks[tool.id]
        if not lk.acquire(blocking=False):
            raise RuntimeError(f"Another operation is already in progress for {tool.name}")
        try:
            return tool.install()
        finally:
            lk.release()

    def uninstall_tool(self, tool_id):
        tool = self._tool(tool_id)
        lk = self.update_locks[tool.id]
        if not lk.acquire(blocking=False):
            raise RuntimeError(f"Another operation is already in progress for {tool.name}")
        try:
            return tool.uninstall()
        finally:
            lk.release()

    def clean_config(self, tool_id):
        tool = self._tool(tool_id)
        lk = self.update_locks[tool.id]
        if not lk.acquire(blocking=False):
            raise RuntimeError(f"Another operation is already in progress for {tool.name}")
        try:
            with self.lock:
                return _archive_config_paths(tool, self.backups)
        finally:
            lk.release()

    def sync_preview(self, policy: dict | None = None, scope: str = "active", tool_ids: list[str] | None = None) -> dict:
        pol = _normalize_policy(policy)
        included_ids, inst_map = _select_sync_tools(self, scope, tool_ids)
        rows = [_tool_sync_diff(t, pol, t.id in included_ids, inst_map[t.id]) for t in self.tools]
        total = sum(len(r["changes"]) for r in rows)
        return {"policy": pol, "scope": scope, "tools": rows, "totalChanges": total}

    def apply_unified_policy(self, policy: dict | None = None, scope: str = "active", tool_ids: list[str] | None = None) -> dict:
        pol = _normalize_policy(policy)
        with self.lock:
            included_ids, inst_map = _select_sync_tools(self, scope, tool_ids)
            applied = []
            skipped = []
            errors = []
            for t in self.tools:
                diff = _tool_sync_diff(t, pol, t.id in included_ids, inst_map[t.id])
                if diff["status"] == "skip":
                    skipped.append({"id": t.id, "name": t.name, "reason": diff["reason"]})
                    continue
                if not diff["changes"]:
                    continue
                cnt = 0
                for ch in diff["changes"]:
                    try:
                        if t.id == "copilot" and ch["key"] == "telemetry":
                            t.disable_telemetry()
                        else:
                            t.set_setting(ch["key"], ch["to"])
                        cnt += 1
                    except Exception as e:
                        errors.append(f"{t.name}.{ch['key']}: {e}")
                if cnt:
                    applied.append({"id": t.id, "name": t.name, "count": cnt, "changes": diff["changes"]})
            return {
                "ok": not errors,
                "policy": pol,
                "scope": scope,
                "applied": applied,
                "skipped": skipped,
                "errors": errors,
                "backup": str(self.backups.root),
            }

    def export_profile(self) -> dict:
        with self.lock:
            harnesses = {}
            for t in self.tools:
                inst = t.install_info()
                st = t.settings_info()
                settings_map = {c["key"]: c["value"] for c in (st.get("controls") or [])}
                rules_map = {}
                scan_data = t.scan()
                allowed_kinds = set(st.get("addRuleKinds") or []) - {"additionalDirectories"}
                for g in scan_data.get("globals") or []:
                    for kind, items in (g.get("rules") or {}).items():
                        if kind not in allowed_kinds:
                            continue
                        for r in items:
                            text = r.get("text") if isinstance(r, dict) else r
                            editable = bool(r.get("editable")) if isinstance(r, dict) else True
                            if editable and _is_portable_rule(text):
                                bucket = rules_map.setdefault(kind, [])
                                if text not in bucket:
                                    bucket.append(text)
                harnesses[t.id] = {
                    "installed": bool(inst.get("installed")),
                    "settings": settings_map,
                    "rules": rules_map,
                }
            return {
                "schemaVersion": 1,
                "app": "AI Access Monitor",
                "exportedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "sourcePlatform": sys.platform,
                "harnesses": harnesses,
            }

    def _plan_import(self, profile: dict, scope: str = "active"):
        if not isinstance(profile, dict) or profile.get("schemaVersion") != 1:
            raise ValueError("Unsupported profile format (expected schemaVersion: 1).")
        harnesses = profile.get("harnesses")
        if not isinstance(harnesses, dict):
            raise ValueError("Profile is missing harnesses object.")
        included_ids, inst_map = _select_sync_tools(self, scope, None)
        plan = []
        missing_harnesses = []
        for t in self.tools:
            entry = harnesses.get(t.id)
            if not isinstance(entry, dict):
                continue
            if entry.get("installed") and not inst_map[t.id]["installed"]:
                missing_harnesses.append({"id": t.id, "name": t.name})
            if t.id not in included_ids:
                continue
            st = t.settings_info()
            if not st.get("editable"):
                continue
            ctrls = {c["key"]: c for c in (st.get("controls") or [])}
            setting_changes = []
            for k, val in (entry.get("settings") or {}).items():
                if k in ctrls and ctrls[k].get("value") != val:
                    setting_changes.append({"key": k, "from": ctrls[k].get("value"), "to": val})

            allowed_kinds = set(st.get("addRuleKinds") or []) - {"additionalDirectories"}
            existing_rules: dict[str, set[str]] = {}
            if allowed_kinds and getattr(t, "add_rule", None):
                scan_data = t.scan()
                for g in scan_data.get("globals") or []:
                    for kind, items in (g.get("rules") or {}).items():
                        for r in items:
                            txt = r.get("text") if isinstance(r, dict) else r
                            if isinstance(txt, str):
                                existing_rules.setdefault(kind, set()).add(txt)
            rule_additions = []
            for kind, items in (entry.get("rules") or {}).items():
                if kind not in allowed_kinds or not isinstance(items, list):
                    continue
                for rule in items:
                    if isinstance(rule, str) and _is_portable_rule(rule) and rule not in existing_rules.get(kind, set()):
                        rule_additions.append({"kind": kind, "rule": rule})
            if setting_changes or rule_additions:
                plan.append({
                    "id": t.id,
                    "name": t.name,
                    "tool": t,
                    "settingChanges": setting_changes,
                    "ruleAdditions": rule_additions,
                })
        return plan, missing_harnesses

    def import_profile(self, profile: dict, dry_run: bool = False, scope: str = "active") -> dict:
        with self.lock:
            plan, missing_harnesses = self._plan_import(profile, scope)
            tools_out = [
                {
                    "id": p["id"],
                    "name": p["name"],
                    "settingChanges": p["settingChanges"],
                    "ruleAdditions": p["ruleAdditions"],
                }
                for p in plan
            ]
            total_changes = sum(len(p["settingChanges"]) + len(p["ruleAdditions"]) for p in plan)
            if dry_run:
                return {
                    "ok": True,
                    "dryRun": True,
                    "scope": scope,
                    "totalChanges": total_changes,
                    "tools": tools_out,
                    "missingHarnesses": missing_harnesses,
                }
            applied_count = 0
            errors = []
            for p in plan:
                t = p["tool"]
                for ch in p["settingChanges"]:
                    try:
                        t.set_setting(ch["key"], ch["to"])
                        applied_count += 1
                    except Exception as e:
                        errors.append(f"{t.name}.{ch['key']}: {e}")
                for ra in p["ruleAdditions"]:
                    try:
                        t.add_rule(ra["kind"], ra["rule"])
                        applied_count += 1
                    except Exception as e:
                        errors.append(f"{t.name}.add_rule({ra['kind']}): {e}")
            return {
                "ok": not errors,
                "dryRun": False,
                "scope": scope,
                "appliedCount": applied_count,
                "tools": tools_out,
                "missingHarnesses": missing_harnesses,
                "errors": errors,
                "backup": str(self.backups.root),
            }

    def _tool(self, tool_id):
        if tool_id not in self.by_id:
            raise KeyError(tool_id)
        return self.by_id[tool_id]

    def trust(self, tool_id, path):
        with self.lock:
            tool = self._tool(tool_id)
            tool.scan()
            grant = getattr(tool, "trust", None)
            if grant is None:
                raise ValueError(f"{tool.name} trust is changed with Untrust and Forget")
            return grant(path)

    def untrust(self, tool_id, path):
        with self.lock:
            self._tool(tool_id).scan()
            return self._tool(tool_id).untrust(path)

    def forget(self, tool_id, paths):
        with self.lock:
            self._tool(tool_id).scan()
            return self._tool(tool_id).forget(list(paths))

    def remove_rule(self, tool_id, file, kind, rule):
        with self.lock:
            self._tool(tool_id).scan()
            return self._tool(tool_id).remove_rule(file, kind, rule)

    def missing(self, tool_id=None):
        tools = [self._tool(tool_id)] if tool_id else self.tools
        out = []
        for t in tools:
            for path in t.missing():
                out.append((t.id, path))
        return out


def open_app(tool_id):
    name = APPS.get(tool_id)
    if not name:
        raise KeyError(tool_id)
    if sys.platform == "win32":
        exe = _win_app_exe(tool_id)
        if not exe:
            raise FileNotFoundError(f"{name} executable not found")
        subprocess.Popen([exe], **_SUBPROC_KW)
    else:
        subprocess.run(["open", "-a", name], check=False)


# ---------------- web ui ----------------
PAGE = r"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>AI Access Monitor</title>
<style>
:root{--bg:#f5f5f2;--card:#fff;--fg:#1a1a18;--mut:#6b6b66;--line:#e3e2dc;--acc:#c2410c;--ok:#15803d;--warn:#b45309;--bad:#b91c1c}
@media (prefers-color-scheme:dark){:root{--bg:#141413;--card:#1d1d1b;--fg:#ecebe7;--mut:#9c9b95;--line:#2f2e2b;--acc:#fb923c;--ok:#4ade80;--warn:#fbbf24;--bad:#f87171}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 -apple-system,system-ui,sans-serif}
main{max-width:1320px;margin:0 auto;padding:20px 24px 64px}
.top{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;margin-bottom:10px}
.top-act{display:flex;gap:8px;flex-wrap:wrap}
h1{font-size:21px;margin:0 0 2px;letter-spacing:-.01em}.mut{color:var(--mut)}
.sec{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:18px 0 8px;flex-wrap:wrap}
.sec b{font-size:15px}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:10px 0}
.stat-row{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.stat-pill{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:4px 10px;font-size:12px}
.stat-pill b{font-size:14px;margin-right:4px}
button{font:inherit;border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:7px;padding:5px 11px;cursor:pointer;transition:border-color .12s}
button:hover{border-color:var(--acc)}button:disabled{opacity:.55;cursor:default}button.on{background:var(--fg);color:var(--bg);border-color:var(--fg)}
button.danger{color:var(--bad)}button.pri{border-color:var(--acc);color:var(--acc);font-weight:600}
button.sm{padding:3px 9px;font-size:12px}
.warn{background:color-mix(in srgb,var(--warn) 12%,transparent);border:1px solid color-mix(in srgb,var(--warn) 55%,transparent);padding:7px 12px;border-radius:8px;margin:6px 0;font-size:13px}
details.notices{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:6px 12px;margin:8px 0;font-size:13px}
details.notices summary{cursor:pointer;color:var(--mut);user-select:none}
details.notices ul{margin:6px 0 2px 18px;padding:0;color:var(--mut);font-size:12px}
.ubanner{display:none;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap;background:color-mix(in srgb,var(--acc) 13%,transparent);border:1px solid var(--acc);padding:9px 14px;border-radius:9px;margin:10px 0}
.ubanner.show{display:flex}
.ugrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(245px,1fr));gap:10px}
.ucard{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;display:flex;flex-direction:column;gap:8px;justify-content:space-between}
.ucard.sel{border-color:var(--acc)}
.ucard-hd{display:flex;gap:6px;align-items:flex-start;justify-content:space-between}
.ucard-title{font-weight:650;font-size:15px;cursor:pointer}.ucard-title:hover{color:var(--acc)}
.ver-line{font-family:ui-monospace,Menlo,monospace;font-size:11px;color:var(--mut)}
.ulim{font-size:12px}.ulim-top{display:flex;justify-content:space-between;gap:8px;margin-bottom:3px}
.ubar{height:6px;border-radius:99px;background:var(--line);overflow:hidden}.ufill{height:100%;border-radius:99px;background:var(--ok)}
.ufill.warn{background:var(--warn)}.ufill.bad{background:var(--bad)}
.ustats{display:flex;flex-wrap:wrap;gap:5px}.ustat{background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:2px 7px;font-size:11px}
.ucard-ft{display:flex;gap:6px;align-items:center;justify-content:space-between;flex-wrap:wrap;padding-top:4px;border-top:1px solid var(--line)}
.ucard-act{display:flex;gap:6px;flex-wrap:wrap}
.upriv{background:var(--bg);border:1px solid var(--line);border-radius:7px;padding:6px 8px;font-size:11px;display:flex;flex-direction:column;gap:3px}
.upriv-top{display:flex;align-items:center;justify-content:space-between;gap:6px}
.toolname{font-weight:600;margin:18px 0 6px}
.row{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:6px 0}
.head{display:flex;gap:8px;align-items:center;padding:8px 12px;cursor:pointer;flex-wrap:wrap}
.path{flex:1;font-family:ui-monospace,Menlo,monospace;font-size:13px;word-break:break-all;min-width:180px}
.missing .path{text-decoration:line-through;color:var(--mut)}
.tag{font-size:11px;border-radius:99px;padding:1px 8px;border:1px solid currentColor;white-space:nowrap}
.t-ok{color:var(--ok)}.t-no{color:var(--mut)}.t-miss{color:var(--bad)}.t-wide{color:var(--warn)}
.body{border-top:1px solid var(--line);padding:8px 12px;display:none}.open .body{display:block}
.file{margin:6px 0 10px}.file code{font-size:12px}
.rule{display:flex;gap:8px;align-items:center;font-family:ui-monospace,Menlo,monospace;font-size:12px;padding:2px 0}
.rule button{padding:0 6px;font-size:11px}
.k{width:150px;color:var(--mut);flex:none}input,select{font:inherit;padding:5px 9px;border:1px solid var(--line);border-radius:7px;background:var(--card);color:var(--fg)}input{flex:1;min-width:180px}
.tabs{display:flex;gap:6px;margin:4px 0 12px;border-bottom:1px solid var(--line);padding-bottom:8px}
.tab{background:transparent;border-color:transparent;color:var(--mut);font-weight:600;padding:5px 12px}.tab:hover{color:var(--fg);border-color:var(--line)}
.tab.on{background:var(--card);color:var(--fg);border-color:var(--line)}
.hide{display:none!important}
.stbl-wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px;margin:8px 0 14px}
.stbl{width:100%;border-collapse:collapse;font-size:12px}
.stbl th,.stbl td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:middle}
.stbl th{font-weight:600;color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.03em}
.stbl tr:last-child td{border-bottom:none}.stbl tbody tr{cursor:pointer}.stbl tbody tr:hover{background:color-mix(in srgb,var(--acc) 5%,transparent)}
.stbl tbody tr.sel{background:color-mix(in srgb,var(--acc) 9%,transparent)}
.scard{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:10px 0;display:flex;flex-direction:column;gap:10px}
.scard-hd{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap}
.sctrls{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px}
.sctrl{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:8px 10px;display:flex;flex-direction:column;gap:5px;font-size:12px}
.sctrl label{color:var(--mut);font-weight:500}
.srules{border-top:1px solid var(--line);padding-top:8px;display:flex;flex-direction:column;gap:4px}
.srule{display:flex;gap:8px;align-items:center;font-family:ui-monospace,Menlo,monospace;font-size:12px;padding:3px 0;border-bottom:1px dashed var(--line)}
.srule:last-child{border-bottom:none}.sadd{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-top:6px}
.hgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px;margin-top:10px}
.hcard{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;display:flex;flex-direction:column;gap:8px;justify-content:space-between}
.hmeta{display:flex;flex-direction:column;gap:4px;font-size:12px}
.hmeta-row{display:flex;gap:8px;align-items:baseline}.hmeta-k{width:76px;flex:none;color:var(--mut)}.hmeta-v{flex:1;word-break:break-all}
.hout{margin:4px 0 0;padding:7px 9px;border-radius:7px;background:var(--bg);border:1px solid var(--line);font:11px/1.4 ui-monospace,Menlo,monospace;white-space:pre-wrap;word-break:break-word;max-height:130px;overflow:auto}
.hinfo{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px 12px;font-size:12px;color:var(--mut);margin:8px 0}
.sync-box{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:8px 0 14px;display:flex;flex-direction:column;gap:10px}
.sync-hd{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap}
.sync-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:8px}
.sync-chips{display:flex;flex-wrap:wrap;gap:6px}
.sync-diff{font-size:12px;padding:6px 10px;border-radius:8px;background:var(--bg);border:1px solid var(--line);white-space:pre-wrap}
</style></head><body><main>
<div class="top">
 <div>
  <h1>AI Access Monitor</h1>
  <div class="mut" id="sub">Loading…</div>
 </div>
 <div class="top-act">
  <button id="refreshVersions">Check updates</button>
  <button id="refreshUsage">Refresh usage</button>
  <button id="refreshAll">Refresh all</button>
 </div>
</div>
<div class="tabs">
 <button class="tab on" data-tab="overview">Overview &amp; Folders</button>
 <button class="tab" data-tab="settings">Settings &amp; Permissions</button>
 <button class="tab" data-tab="harnesses">Harness Manager</button>
</div>
<div id="view-overview">
<div id="updateBanner" class="ubanner"></div>
<div id="warn"></div>
<div class="sec"><b>Agents · versions &amp; usage</b><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><button class="sm" id="toggleUninst">Show not-installed</button><span class="mut" id="asub">Checking…</span></div></div>
<div class="ugrid" id="agents"></div>
<div class="sec"><b>Folder access &amp; rules</b><div class="stat-row" id="stats"></div></div>
<div class="bar" id="tools"></div>
<div class="bar">
 <button data-f="all" class="on">All</button><button data-f="trusted">Trusted</button>
 <button data-f="untrusted">Not trusted</button><button data-f="missing">Missing</button>
 <button data-f="rules">Has rules</button><button data-f="wide">Wide folders</button>
 <input id="q" placeholder="Filter by path…">
 <button class="danger" id="prune">Forget all missing</button>
</div>
<div id="list"></div>
</div>
<div id="view-settings" class="hide"></div>
<div id="view-harnesses" class="hide"></div>
</main><script>
const T=new URLSearchParams(location.search).get('token');
let S=null, U=null, V=null, I=null, F='all', TOOL='all', TAB='overview', STOOL='all', SQ='', HIDE_UNINST=true, open=new Set(), UPD={}, HACT={}, SYNC_POL={approval:'balanced',sandbox:'on',privacy:'max'}, SYNC_SCOPE='active', SYNC_PREV=null, SYNC_MSG=null, SYNC_BUSY=false;
const isToolInstalled=id=>{
  if(I&&I.tools){const h=I.tools.find(x=>x.id===id);if(h)return h.installed!==false;}
  if(S&&S.tools){const s=S.tools.find(x=>x.id===id);if(s)return s.installed!==false;}
  return true;
};
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const enc=s=>encodeURIComponent(s);
async function api(u,b){const r=await fetch(u,{method:b?'POST':'GET',headers:{'X-Token':T,'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});const j=await r.json();if(!r.ok)throw new Error(j.error||r.status);return j}
function nRules(files){return (files||[]).reduce((a,f)=>a+Object.values(f.rules||{}).reduce((x,l)=>x+l.length,0),0)}
function ruleRows(f){return Object.entries(f.rules||{}).flatMap(([k,l])=>l.map(r=>{
  const text=typeof r==='string'?r:r.text; const editable=typeof r==='string'?true:!!r.editable;
  const btn=editable?`<button class="danger" data-rm="1" data-file="${enc(f.file)}" data-kind="${enc(k)}" data-rule="${enc(text)}">remove</button>`:'';
  return `<div class="rule"><span class="k">${esc(k)}</span><span style="flex:1">${esc(text)}</span>${btn}</div>`;
})).join('')||'<div class="mut">no rules</div>'}
function filesHtml(fs){return (fs||[]).map(f=>`<div class="file"><code>${esc(f.file)}</code> <span class="tag t-no">${esc(f.scope)}</span>${f.error?` <span class="t-miss">parse error: ${esc(f.error)}</span>`:''}${ruleRows(f)}</div>`).join('')}
function matches(p){
  if(F==='trusted'&&!(p.trusted&&p.exists)) return false;
  if(F==='untrusted'&&!(p.trusted===false||p.trustLabel==='no trust record'||p.trustLabel==='opened, no trust record'||p.trustLabel==='session history')) return false;
  if(F==='missing'&&p.exists) return false;
  if(F==='rules'&&!(nRules(p.files)+(p.legacy||[]).length)) return false;
  if(F==='wide'&&!(p.wide&&p.trusted)) return false;
  const q=document.getElementById('q').value.toLowerCase();
  return p.path.toLowerCase().includes(q);
}
function renderWarnings(tools){
  const urgent=[], notices=[];
  for(const t of tools){
    for(const w of t.warnings){
      if(/ is running/i.test(w)) notices.push(`<li><b>${esc(t.name)}:</b> ${esc(w)}</li>`);
      else urgent.push(`<div class="warn"><b>${esc(t.name)}.</b> ${esc(w)}</div>`);
    }
  }
  const nHtml=notices.length?`<details class="notices"><summary>${notices.length} active-session notice${notices.length>1?'s':''} (click to view)</summary><ul>${notices.join('')}</ul></details>`:'';
  document.getElementById('warn').innerHTML=urgent.join('')+nHtml;
}
function render(){if(!S)return;
 if(HIDE_UNINST&&TOOL!=='all'&&!isToolInstalled(TOOL)) TOOL='all';
 const visTools=HIDE_UNINST?S.tools.filter(t=>isToolInstalled(t.id)):S.tools;
 const hiddenN=S.tools.length-S.tools.filter(t=>isToolInstalled(t.id)).length;
 const tu=document.getElementById('toggleUninst');
 if(tu){
   tu.classList.toggle('on',!HIDE_UNINST);
   tu.textContent=HIDE_UNINST?(hiddenN?`Show not-installed (${hiddenN} hidden)`:'Show not-installed'):'Hide not-installed';
 }
 const tools=visTools.filter(t=>TOOL==='all'||t.id===TOOL);
 document.getElementById('sub').textContent='Refreshed '+S.scannedAt+' · backups '+S.backupDir;
 renderWarnings(visTools);
 const all=visTools.flatMap(t=>t.projects);
 const shown=tools.flatMap(t=>t.projects);
 document.getElementById('stats').innerHTML=[
  ['Folders',all.length],
  ['Trusted',all.filter(p=>p.trusted&&p.exists).length],
  ['Missing',all.filter(p=>!p.exists).length],
  ['Wide',all.filter(p=>p.wide&&p.trusted).length],
  ['Rules',visTools.reduce((a,t)=>a+t.projects.reduce((b,p)=>b+nRules(p.files),0)+nRules(t.globals),0)]
 ].map(([a,b])=>`<span class="stat-pill"><b>${b}</b><span class="mut">${a}</span></span>`).join('');
 document.getElementById('tools').innerHTML=['all',...visTools.map(t=>t.id)].map(id=>{
   const name=id==='all'?'All tools':S.tools.find(t=>t.id===id).name;
   return `<button data-tool="${id}" class="${TOOL===id?'on':''}">${esc(name)}</button>`;
 }).join('');
 document.getElementById('prune').disabled=!shown.some(p=>!p.exists&&p.forgettable);
 document.getElementById('list').innerHTML=tools.map(t=>{
   const rows=t.projects.filter(matches);
   const global=t.globals&&t.globals.length?`<div class="row ${open.has(t.id+'::__g')?'open':''}" data-tool="${t.id}" data-p="__g"><div class="head"><span class="path">Global · ${esc(t.name)}</span>${t.mode?`<span class="tag t-wide">${esc(t.mode)}</span>`:''}<span class="tag t-no">${nRules(t.globals)} rules</span></div><div class="body">${filesHtml(t.globals)}</div></div>`:'';
   const body=rows.map(p=>{
     const n=nRules(p.files);
     const key=t.id+'::'+p.path;
     const actions=[];
     if(t.id==='grok'&&p.exists&&p.trusted!==true) actions.push(`<button data-a="trust">Trust</button>`);
     if(p.trusted&&p.exists) actions.push(`<button data-a="untrust">Untrust</button>`);
     else if(t.id==='grok'&&p.exists&&(p.trustLabel==='no trust record'||p.trustLabel==='opened, no trust record')) actions.push(`<button data-a="untrust">Don't trust</button>`);
     if(p.forgettable) actions.push(`<button class="danger" data-a="forget">Forget</button>`);
     return `<div class="row ${p.exists?'':'missing'} ${open.has(key)?'open':''}" data-tool="${t.id}" data-p="${enc(p.path)}"><div class="head"><span class="path">${esc(p.path)}</span>
      ${!p.exists?'<span class="tag t-miss">missing</span>':''}
      <span class="tag ${p.trusted?'t-ok':'t-no'}">${esc(p.trustLabel)}</span>
      ${p.wide&&p.trusted?'<span class="tag t-wide">wide</span>':''}
      ${n?`<span class="tag t-no">${n} rules</span>`:''}
      ${actions.join('')}</div>
      <div class="body">${(p.legacy||[]).length?`<div class="file"><code>allowedTools (old format)</code>${p.legacy.map(r=>`<div class="rule"><span style="flex:1">${esc(r)}</span></div>`).join('')}</div>`:''}
      ${p.exists?(filesHtml(p.files)||'<div class="mut">No permission file in this folder.</div>'):(p.source==='opened'?'<div class="mut">This folder is gone. Forget moves its Grok session folder to ~/.ai-access-backups.</div>':(t.id==='opencode'?'<div class="mut">This folder is gone. Forget removes its OpenCode DB records and sessions (backed up to ~/.ai-access-backups).</div>':(t.id==='vscode'?'<div class="mut">This folder is gone. Forget removes it from VS Code Workspace Trust (backed up to ~/.ai-access-backups).</div>':(t.id==='copilot'?(p.source==='session'?'<div class="mut">This folder is gone. Forget archives its Copilot CLI session folders to ~/.ai-access-backups.</div>':'<div class="mut">This folder is gone. Forget removes it from ~/.copilot/config.json and archives any missing sessions to ~/.ai-access-backups.</div>'):'<div class="mut">This folder is gone. Forget removes its saved trust entry.</div>'))))}</div></div>`;
   }).join('');
   const mode=t.mode&&!(t.globals&&t.globals.length)?`<div class="mut">${esc(t.mode)}</div>`:'';
   return `<div class="toolname">${esc(t.name)}</div>${mode}${global}${body||'<p class="mut">Nothing matches.</p>'}`;
 }).join('')||'<p class="mut">Nothing matches.</p>';
 renderAgents();
 renderSettings();
 renderHarnesses();
}
function isRiskyVal(v, warnList){
  if(!warnList||!warnList.length) return false;
  return warnList.some(w=>String(w)===String(v));
}
function collectToolRules(t){
  const out=[];
  const pushFile=(f,scopeLbl)=>{
    for(const [k,items] of Object.entries(f.rules||{})){
      for(const r of items){
        const text=typeof r==='string'?r:r.text;
        const editable=typeof r==='string'?true:!!r.editable;
        out.push({scope:scopeLbl,file:f.file,kind:k,text,editable});
      }
    }
  };
  for(const g of (t.globals||[])) pushFile(g,g.scope||'global');
  for(const p of (t.projects||[])){
    const base=(p.path.split(/[\\/]/).filter(Boolean).pop())||p.path;
    for(const f of (p.files||[])) pushFile(f,`${base} (${f.scope||'project'})`);
    for(const leg of (p.legacy||[])) out.push({scope:base,file:'',kind:'legacy',text:leg,editable:false});
  }
  return out;
}
function renderSettings(){
  const el=document.getElementById('view-settings');
  if(!S||!el) return;
  if(HIDE_UNINST&&STOOL!=='all'&&!isToolInstalled(STOOL)) STOOL='all';
  const visTools=HIDE_UNINST?S.tools.filter(t=>isToolInstalled(t.id)):S.tools;
  const hiddenN=S.tools.length-S.tools.filter(t=>isToolInstalled(t.id)).length;
  const sumCls=(v)=>/bypass|yolo|allow-all|always-approve|autopilot|danger|auto|off/i.test(String(v||''))?'t-wide':'t-ok';
  const matrixRows=visTools.map(t=>{
    const st=t.settings||{};
    const pr=t.privacy||{};
    const rules=collectToolRules(t);
    const allowN=rules.filter(r=>r.kind==='allow'||r.kind==='allowedUrls').length;
    const guardN=rules.filter(r=>r.kind==='ask'||r.kind==='deny'||r.kind==='deniedUrls').length;
    const trustN=t.projects.filter(p=>p.trusted&&p.exists).length;
    const prCls=pr.status==='private'?'t-ok':(pr.status==='sharing'?'t-miss':(pr.status==='telemetry'?'t-wide':'t-no'));
    const mCls=/bypass|yolo|allow-all|always-approve|autopilot|auto|^allow$/i.test(String(st.modeSummary||''))?'t-miss':'t-ok';
    const sbCls=/off|danger/i.test(String(st.sandboxSummary||''))?'t-wide':'t-no';
    return `<tr class="${STOOL===t.id?'sel':''}" data-strow="${t.id}">
      <td><b>${esc(t.name)}</b></td>
      <td><span class="tag ${mCls}">${esc(st.modeSummary||t.mode||'default')}</span></td>
      <td><span class="tag ${sbCls}">${esc(st.sandboxSummary||'default')}</span></td>
      <td><span class="tag ${prCls}">${esc(pr.label||'—')}</span></td>
      <td>${allowN}</td>
      <td>${guardN}</td>
      <td>${trustN}</td>
      <td><code style="font-size:11px">${esc(t.configPath||'')}</code></td>
    </tr>`;
  }).join('');

  const filterBtns=['all',...visTools.map(t=>t.id)].map(id=>{
    const name=id==='all'?'All harnesses':S.tools.find(x=>x.id===id).name;
    return `<button data-stool="${id}" class="${STOOL===id?'on':''}">${esc(name)}</button>`;
  }).join('');

  const sq=SQ.toLowerCase();
  const shown=visTools.filter(t=>STOOL==='all'||t.id===STOOL);
  const cards=shown.map(t=>{
    const st=t.settings||{};
    const pr=t.privacy||{};
    const prCls=pr.status==='private'?'t-ok':(pr.status==='sharing'?'t-miss':(pr.status==='telemetry'?'t-wide':'t-no'));
    const privBtn=pr.portalUrl?`<button class="sm" data-priv="${t.id}">${esc(pr.portalLabel||'Privacy')} ↗</button>`:'';
    const disBtn=pr.canDisableTelemetry?`<button class="sm pri" data-distelem="${t.id}">Disable telemetry</button>`:'';
    const runTag=t.running?`<span class="tag t-ok">running</span>`:'';

    const ctrls=(st.controls||[]).map(c=>{
      const risky=isRiskyVal(c.value,c.warn);
      const opts=c.type==='bool'
        ? [['true','Enabled (On)'],['false','Disabled (Off)']].map(([v,lbl])=>`<option value="${v}" ${String(!!c.value).toLowerCase()===v?'selected':''}>${lbl}</option>`).join('')
        : (c.options||[]).map(o=>`<option value="${esc(o)}" ${c.value===o?'selected':''}>${esc(o)}</option>`).join('');
      return `<div class="sctrl">
        <label>${esc(c.label)} ${risky?'<span class="tag t-wide">elevated</span>':''}</label>
        <select data-set-tool="${t.id}" data-set-key="${esc(c.key)}">${opts}</select>
      </div>`;
    }).join('');
    const ctrlsHtml=ctrls?`<div class="sctrls">${ctrls}</div>`:`<div class="mut" style="font-size:12px">${st.editable?'No editable global mode switches exposed for this harness.':'Config file is non-JSON or read-only — edit file manually.'}</div>`;

    const allRules=collectToolRules(t).filter(r=>!sq||r.text.toLowerCase().includes(sq)||r.kind.toLowerCase().includes(sq)||r.scope.toLowerCase().includes(sq)||t.name.toLowerCase().includes(sq));
    const rHtml=allRules.length?allRules.map(r=>{
      const rmBtn=r.editable?`<button class="danger sm" data-rm="1" data-rtool="${enc(t.id)}" data-file="${enc(r.file)}" data-kind="${enc(r.kind)}" data-rule="${enc(r.text)}">remove</button>`:'';
      const kCls=r.kind==='allow'||r.kind==='allowedUrls'?'t-ok':(r.kind==='deny'||r.kind==='deniedUrls'?'t-miss':(r.kind==='ask'?'t-wide':'t-no'));
      return `<div class="srule"><span class="tag ${kCls}">${esc(r.kind)}</span><span class="tag t-no">${esc(r.scope)}</span><span style="flex:1;word-break:break-all">${esc(r.text)}</span>${rmBtn}</div>`;
    }).join(''):`<div class="mut" style="font-size:12px">${sq?'No matching rules.':'No explicit rules configured.'}</div>`;

    const addKinds=st.addRuleKinds||[];
    const addHtml=addKinds.length?`<div class="sadd">
      <select data-akind="${t.id}">${addKinds.map(k=>`<option value="${esc(k)}">${esc(k)}</option>`).join('')}</select>
      <input data-arule="${t.id}" placeholder="${esc(st.rulePlaceholder||'Add rule…')}">
      <button class="pri sm" data-addrule="${t.id}">Add rule</button>
    </div>`:'';

    return `<div class="scard">
      <div class="scard-hd">
        <div><b style="font-size:15px">${esc(t.name)}</b> ${runTag} <span class="tag ${prCls}">${esc(pr.label||'')}</span>
          <div class="mut" style="font-size:11px;margin-top:2px"><code>${esc(t.configPath||'')}</code></div>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap">${disBtn}${privBtn}</div>
      </div>
      ${ctrlsHtml}
      <div class="srules">
        <div style="font-size:12px;font-weight:600;margin-bottom:4px">Permissions &amp; rules (${allRules.length})</div>
        ${rHtml}
        ${addHtml}
      </div>
    </div>`;
  }).join('');

  const syncCard=(()=>{
    const a=SYNC_POL.approval, sb=SYNC_POL.sandbox, p=SYNC_POL.privacy;
    const isPres=k=>(k==='strict'&&a==='strict'&&sb==='on'&&p==='max')||(k==='balanced'&&a==='balanced'&&sb==='on'&&p==='max')||(k==='permissive'&&a==='permissive'&&sb==='on'&&p==='max');
    const prevTools=(SYNC_PREV&&SYNC_PREV.tools)||[];
    const tot=SYNC_PREV?SYNC_PREV.totalChanges:0;
    const chips=prevTools.length?prevTools.map(r=>{
      if(r.status==='change'){
        const d=r.changes.map(c=>`${c.key}: ${c.from} → ${c.to}`).join(', ');
        return `<span class="tag t-wide" title="${esc(d)}">${esc(r.name)}: ${r.changes.length} change${r.changes.length>1?'s':''}</span>`;
      }
      if(r.status==='match') return `<span class="tag t-ok">${esc(r.name)}: ✓ in sync</span>`;
      return `<span class="tag t-no" title="${esc(r.reason||'')}">${esc(r.name)}: skipped</span>`;
    }).join(''):'<span class="mut" style="font-size:12px">Loading sync preview…</span>';
    const diffLines=prevTools.filter(r=>r.changes&&r.changes.length).map(r=>`<b>${esc(r.name)}:</b> `+r.changes.map(c=>`${esc(c.key)} (${esc(c.from)} → ${esc(c.to)})`).join(', ')).join('\n');
    const msgHtml=SYNC_MSG?`<div class="${SYNC_MSG.ok===false?'t-miss':'t-ok'}" style="font-size:12px;white-space:pre-wrap">${esc(SYNC_MSG.text)}</div>`:'';
    return `<div class="sync-box">
      <div class="sync-hd">
        <div>
          <b style="font-size:15px">One-Touch Sync Across Harnesses</b>
          <div class="mut" style="font-size:12px">Translate one unified security posture to all harnesses, or export/import a secret-free profile between machines.</div>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap">
          <button class="sm" id="exportProfile">Export profile (.json)</button>
          <button class="sm" id="importProfile">Import profile (.json)</button>
          <input type="file" id="importFile" accept=".json,application/json" style="display:none">
        </div>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
        <span class="mut" style="font-size:12px">Presets:</span>
        <button class="sm ${isPres('strict')?'on':''}" data-preset="strict">Strict / Safe</button>
        <button class="sm ${isPres('balanced')?'on':''}" data-preset="balanced">Balanced</button>
        <button class="sm ${isPres('permissive')?'on':''}" data-preset="permissive">Permissive</button>
        <button class="sm pri" id="privacyLockAll">Privacy Lock All</button>
      </div>
      <div class="sync-grid">
        <div class="sctrl"><label>Approval posture</label><select data-sync="approval">
          <option value="strict" ${a==='strict'?'selected':''}>Strict (always ask)</option>
          <option value="balanced" ${a==='balanced'?'selected':''}>Balanced (ask risky)</option>
          <option value="permissive" ${a==='permissive'?'selected':''}>Permissive (auto-approve)</option>
        </select></div>
        <div class="sctrl"><label>Sandbox &amp; Trust</label><select data-sync="sandbox">
          <option value="on" ${sb==='on'?'selected':''}>On (sandboxed)</option>
          <option value="off" ${sb==='off'?'selected':''}>Off (unrestricted)</option>
        </select></div>
        <div class="sctrl"><label>Telemetry &amp; Sharing</label><select data-sync="privacy">
          <option value="max" ${p==='max'?'selected':''}>Max privacy (telemetry off)</option>
          <option value="default" ${p==='default'?'selected':''}>Default (provider default)</option>
        </select></div>
        <div class="sctrl"><label>Apply to</label><select data-sync="scope">
          <option value="active" ${SYNC_SCOPE==='active'?'selected':''}>Installed &amp; configured</option>
          <option value="installed" ${SYNC_SCOPE==='installed'?'selected':''}>Installed only</option>
          <option value="all" ${SYNC_SCOPE==='all'?'selected':''}>All harnesses</option>
        </select></div>
      </div>
      <div class="sync-chips">${chips}</div>
      ${diffLines?`<div class="sync-diff">${diffLines}</div>`:''}
      <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
        <button class="pri" id="applySync" ${(!tot||SYNC_BUSY)?'disabled':''}>${SYNC_BUSY?'Syncing…':(tot?`Sync all harnesses (${tot} change${tot>1?'s':''})`:'All in sync')}</button>
        ${msgHtml}
      </div>
    </div>`;
  })();

  el.innerHTML=`
    ${syncCard}
    <div class="sec"><b>All harnesses · centralized permissions summary</b><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><button class="sm ${!HIDE_UNINST?'on':''}" id="toggleUninstSettings">${HIDE_UNINST?(hiddenN?`Show not-installed (${hiddenN} hidden)`:'Show not-installed'):'Hide not-installed'}</button><span class="mut">Click a row to filter</span></div></div>
    <div class="stbl-wrap"><table class="stbl">
      <thead><tr><th>Harness</th><th>Mode</th><th>Sandbox</th><th>Data / Privacy</th><th>Allow</th><th>Ask / Deny</th><th>Trusted</th><th>Primary Config</th></tr></thead>
      <tbody>${matrixRows}</tbody>
    </table></div>
    <div class="bar">${filterBtns}<input id="sq" value="${esc(SQ)}" placeholder="Filter rules across all harnesses…"></div>
    ${cards}`;
  const sqInput=document.getElementById('sq');
  if(sqInput){
    sqInput.oninput=e=>{SQ=e.target.value;const pos=e.target.selectionStart;renderSettings();const r=document.getElementById('sq');if(r){r.focus();r.setSelectionRange(pos,pos);}};
  }
}
function barCls(pct){if(pct>=85)return 'bad';if(pct>=50)return 'warn';return ''}
function renderAgents(){
 const banner=document.getElementById('updateBanner');
 const avail=(V&&V.tools?V.tools:[]).filter(t=>t.updateAvailable);
 if(avail.length){
   const desc=avail.map(t=>`${esc(t.name)} (${esc(t.installed||'?')} → ${esc(t.latest||'?')})`).join(', ');
   banner.innerHTML=`<span><b>${avail.length} harness update${avail.length>1?'s':''} available:</b> ${desc}</span><button class="pri sm" id="updateAll">Update all</button>`;
   banner.classList.add('show');
 }else{
   banner.innerHTML='';
   banner.classList.remove('show');
 }
 if(V&&window.webkit&&window.webkit.messageHandlers&&window.webkit.messageHandlers.badge){
   window.webkit.messageHandlers.badge.postMessage(V.updatesAvailable||0);
 }
 const metaBits=[];
 if(V) metaBits.push('versions '+V.checkedAt);
 if(U) metaBits.push('usage '+U.checkedAt);
 if(metaBits.length) document.getElementById('asub').textContent='Checked '+metaBits.join(' · ');

 const sList=(S&&S.tools)||[];
 const ids=sList.length?sList.map(x=>x.id):((V&&V.tools)||[]).map(x=>x.id);
 const shownIds=ids.filter(id=>(!HIDE_UNINST||isToolInstalled(id))&&(TOOL==='all'||id===TOOL));
 if(!shownIds.length){
   document.getElementById('agents').innerHTML='<p class="mut">No installed harnesses detected. Open <b>Harness Manager</b> to install one.</p>';
   return;
 }
 document.getElementById('agents').innerHTML=shownIds.map(id=>{
   const s=sList.find(x=>x.id===id)||{};
   const v=(V&&V.tools?V.tools.find(x=>x.id===id):null)||{};
   const u=(U&&U.tools?U.tools.find(x=>x.id===id):null)||{};
   const st=UPD[id]||{};
   const name=s.name||v.name||u.name||id;

   let vLine=v.installed?`v${v.installed}`:'checking…';
   if(v.updateAvailable&&v.latest) vLine=`v${v.installed||'?'} → v${v.latest}`;
   let badgeTxt='checking', badgeCls='t-no';
   if(V){
     if(v.updateAvailable){badgeTxt='update';badgeCls='t-wide';}
     else if(v.latest&&v.installed===v.latest){badgeTxt='up to date';badgeCls='t-ok';}
     else if(u.plan){badgeTxt=u.plan;badgeCls=u.status==='ok'?'t-ok':'t-no';}
     else if(u.status==='local'){badgeTxt='local';badgeCls='t-no';}
     else if(v.installed){badgeTxt='installed';badgeCls='t-no';}
   }

   const lims=(u.limits||[]).map(l=>{
     const pct=l.usedPct==null?0:Math.max(0,Math.min(100,l.usedPct));
     const right=l.reset?(esc(l.resetsAt||'reset')):(pct.toFixed(0)+'% used'+(l.resetsAt?' · '+esc(l.resetsAt):''));
     return `<div class="ulim"><div class="ulim-top"><span>${esc(l.label)}</span><span class="mut">${right}</span></div><div class="ubar"><div class="ufill ${barCls(pct)}" style="width:${pct}%"></div></div></div>`;
   }).join('');
   const stats=(u.stats||[]).length?`<div class="ustats">${u.stats.map(x=>`<span class="ustat"><span class="mut">${esc(x.label)}:</span> ${esc(x.value)}</span>`).join('')}</div>`:'';
   const noteTxt=u.note||(v.note&&!v.updateAvailable&&v.latest!==v.installed?v.note:'');
   const note=noteTxt?`<div class="mut" style="font-size:11px">${esc(noteTxt)}</div>`:(!U?'<div class="mut" style="font-size:11px">Loading usage…</div>':'');

   const pr=s.privacy||null;
   const prCls=pr?(pr.status==='private'?'t-ok':(pr.status==='sharing'?'t-miss':(pr.status==='telemetry'?'t-wide':'t-no'))):'t-no';
   const prTip=pr&&pr.details&&pr.details.length?pr.details.join('\n'):'';
   const disBtn=pr&&pr.canDisableTelemetry?`<div style="margin-top:4px"><button class="sm pri" data-distelem="${id}">Disable telemetry</button></div>`:'';
   const privHtml=pr?`<div class="upriv" title="${esc(prTip)}"><div class="upriv-top"><span class="mut">Data / training</span><span class="tag ${prCls}">${esc(pr.label)}</span></div><div>${esc(pr.training)}</div>${pr.telemetry?`<div class="mut">${esc(pr.telemetry)}</div>`:''}${disBtn}</div>`:'';

   const btnLbl=st.busy?'Updating…':(v.updateAvailable?`Update to ${v.latest}`:(id==='antigravity'?'Check update':'Update'));
   const updBtn=v.canUpdate?`<button class="sm ${v.updateAvailable?'pri':''}" data-upd="${id}" ${st.busy?'disabled':''}>${esc(btnLbl)}</button>`:'';
   const openBtn=s.app?`<button class="sm" data-open="${id}">Open</button>`:'';
   const privBtn=pr&&pr.portalUrl?`<button class="sm" data-priv="${id}">${esc(pr.portalLabel||'Privacy')} ↗</button>`:'';
   const runTag=s.running?`<span class="tag t-ok">running</span>`:'';
   const msg=st.msg?`<div class="${st.ok===false?'t-miss':'t-ok'}" style="font-size:11px;white-space:pre-wrap">${esc(st.msg)}</div>`:'';

   return `<div class="ucard ${TOOL===id?'sel':''}">
     <div>
       <div class="ucard-hd">
         <div><div class="ucard-title" data-pick="${id}">${esc(name)}</div><div class="ver-line">${esc(vLine)}</div></div>
         <span class="tag ${badgeCls}">${esc(badgeTxt)}</span>
       </div>
     </div>
     <div style="display:flex;flex-direction:column;gap:6px">${lims}${stats}${note}${privHtml}</div>
     <div>
       ${msg}
       <div class="ucard-ft">
         <div class="ucard-act">${updBtn}${openBtn}${privBtn}</div>
         ${runTag}
       </div>
     </div>
   </div>`;
 }).join('');
}
let busy=false, uBusy=false, vBusy=false, iBusy=false;
async function load(){if(busy)return;busy=true;try{S=await api('/api/state');render()}catch(e){document.getElementById('sub').textContent='Error: '+e.message}finally{busy=false}}
async function loadUsage(){if(uBusy)return;uBusy=true;const btn=document.getElementById('refreshUsage');if(btn)btn.disabled=true;try{U=await api('/api/usage');renderAgents()}catch(e){document.getElementById('asub').textContent='Usage error: '+e.message}finally{uBusy=false;if(btn)btn.disabled=false}}
async function loadVersions(){if(vBusy)return;vBusy=true;const btn=document.getElementById('refreshVersions');if(btn)btn.disabled=true;try{V=await api('/api/versions');renderAgents();renderHarnesses()}catch(e){document.getElementById('asub').textContent='Version error: '+e.message}finally{vBusy=false;if(btn)btn.disabled=false}}
async function loadInstalls(){if(iBusy)return;iBusy=true;const btn=document.getElementById('refreshInstalls');if(btn)btn.disabled=true;try{I=await api('/api/installs');renderHarnesses();renderAgents();render()}catch(e){const el=document.getElementById('view-harnesses');if(el&&TAB==='harnesses')el.innerHTML=`<p class="t-miss">Install check error: ${esc(e.message)}</p>`}finally{iBusy=false;if(btn)btn.disabled=false}}
function renderHarnesses(){
  const el=document.getElementById('view-harnesses');
  if(!el) return;
  if(!I){el.innerHTML='<p class="mut">Scanning harness installations…</p>';return;}
  const tools=I.tools||[];
  const instN=tools.filter(h=>h.installed).length;
  const uninstN=tools.length-instN;
  const availN=(V&&V.tools?V.tools:[]).filter(v=>v.updateAvailable&&v.canUpdate).length;
  const plat=I.platform==='darwin'?'macOS':(I.platform==='win32'?'Windows':I.platform);
  const pms=Object.entries(I.pkgManagers||{}).filter(([,ok])=>ok).map(([k])=>k).join(', ')||'none';
  const mLabel=m=>({npm:'npm','brew-cask':'brew cask',brew:'brew',winget:'winget',native:'native',app:'app','vscode-shim':'VS Code shim',other:'binary',none:'not installed'}[m]||m);

  const cards=tools.map(h=>{
    const v=(V&&V.tools?V.tools.find(x=>x.id===h.id):null)||{};
    const act=HACT[h.id]||{};
    const uact=UPD[h.id]||{};
    const opBusy=!!(act.busy||uact.busy);
    let badgeTxt=h.installed?'Installed':'Not installed', badgeCls=h.installed?'t-ok':'t-no';
    if(h.installed&&v.updateAvailable){badgeTxt='Update available';badgeCls='t-wide';}
    const verTxt=v.installed?(v.updateAvailable&&v.latest?`v${v.installed} → v${v.latest}`:`v${v.installed}`):(h.installed?'installed':'—');
    const sameRes=h.cliPath&&h.resolvedPath&&(I.platform==='win32'?h.resolvedPath.toLowerCase()===h.cliPath.toLowerCase():h.resolvedPath===h.cliPath);
    const pathTxt=h.cliPath?(h.resolvedPath&&!sameRes?`${h.cliPath} → ${h.resolvedPath}`:h.cliPath):'Not found in PATH';
    const cmdTxt=h.installed?(h.uninstallCmd||''):(h.installCmd||'');
    const outObj=act.msg?act:(uact.msg?uact:null);
    const outHtml=outObj?`<pre class="hout ${outObj.ok===false?'t-miss':''}">${esc(outObj.msg)}</pre>`:'';
    const updBtn=(h.installed&&v.canUpdate)?`<button class="sm ${v.updateAvailable?'pri':''}" data-upd="${h.id}" ${opBusy?'disabled':''}>${uact.busy?'Updating…':(v.updateAvailable&&v.latest?`Update to ${v.latest}`:'Update')}</button>`:'';
    const instBtn=!h.installed?`<button class="sm pri" data-inst="${h.id}" ${(!h.canInstall||opBusy)?'disabled':''}>${act.busy?'Installing…':'Install'}</button>`:'';
    const cleanBtn=(!h.installed&&h.canCleanConfig)?`<button class="sm danger" data-cleancfg="${h.id}" ${opBusy?'disabled':''}>${act.busy?'Removing…':'Remove config'}</button>`:'';
    const uninstBtn=h.installed?`<button class="sm danger" data-uninst="${h.id}" ${(!h.canUninstall||opBusy)?'disabled':''}>${act.busy?'Removing…':'Uninstall'}</button>`:'';
    const methPill=h.method&&h.method!=='none'?`<span class="tag t-no">${esc(mLabel(h.method))}</span>`:'';

    return `<div class="hcard">
      <div>
        <div class="ucard-hd">
          <div><b style="font-size:15px">${esc(h.name)}</b> ${h.running?'<span class="tag t-ok">running</span>':''}</div>
          <div style="display:flex;gap:5px;flex-wrap:wrap;justify-content:flex-end">
            ${methPill}
            <span class="tag ${badgeCls}">${esc(badgeTxt)}</span>
          </div>
        </div>
        <div class="hmeta" style="margin-top:8px">
          <div class="hmeta-row"><span class="hmeta-k">Version</span><span class="hmeta-v ver-line">${esc(verTxt)}</span></div>
          <div class="hmeta-row"><span class="hmeta-k">Binary</span><span class="hmeta-v"><code>${esc(pathTxt)}</code></span></div>
          <div class="hmeta-row"><span class="hmeta-k">Config</span><span class="hmeta-v"><code>${esc(h.configDir||'')}</code> <span class="tag ${h.configExists?'t-ok':'t-no'}">${h.configExists?'exists':'none'}</span></span></div>
          ${cmdTxt?`<div class="hmeta-row"><span class="hmeta-k">${h.installed?'Uninstall':'Install'}</span><span class="hmeta-v"><code>${esc(cmdTxt)}</code></span></div>`:''}
        </div>
        ${h.note?`<div class="mut" style="font-size:11px;margin-top:6px">${esc(h.note)}</div>`:''}
        ${outHtml}
      </div>
      <div class="ucard-ft">
        <div class="ucard-act">${instBtn}${cleanBtn}${updBtn}${uninstBtn}</div>
        <span class="mut" style="font-size:11px">${h.installed?'Config preserved on uninstall':(h.canCleanConfig?'Moves config to ~/.ai-access-backups':'')}</span>
      </div>
    </div>`;
  }).join('');

  el.innerHTML=`
    <div class="sec">
      <div class="stat-row">
        <span class="stat-pill"><b>${instN}</b><span class="mut">Installed</span></span>
        <span class="stat-pill"><b>${uninstN}</b><span class="mut">Not installed</span></span>
        <span class="stat-pill"><b>${availN}</b><span class="mut">Updates</span></span>
        <span class="stat-pill"><span class="mut">${esc(plat)} · pkg:</span> <b>${esc(pms)}</b></span>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="sm" id="refreshInstalls">Refresh status</button>
        ${availN?`<button class="sm pri" id="updateAll">Update all (${availN})</button>`:''}
      </div>
    </div>
    <div class="hinfo">Uninstalling removes the harness binary/package only. Your config files, trusted folder records, and chat/session history are preserved. Checked at ${esc(I.checkedAt||'')}</div>
    <div class="hgrid">${cards}</div>`;
}
async function runInstall(toolId){
  const h=I&&I.tools?I.tools.find(x=>x.id===toolId):null;
  if(!h||!h.canInstall) return;
  if(!confirm(`Install ${h.name}?\n\nCommand:\n${h.installCmd}\n\nThis installs the CLI globally using your system package manager.`)) return;
  HACT[toolId]={busy:true,msg:''};
  renderHarnesses();
  try{
    const res=await api('/api/install',{tool:toolId});
    HACT[toolId]={busy:false,ok:!!res.ok,msg:res.output||(res.ok?'Installed.':'Install failed.')};
    if(res.install&&I&&I.tools) I.tools=I.tools.map(x=>x.id===toolId?res.install:x);
    if(res.version&&V&&V.tools){
      V.tools=V.tools.map(x=>x.id===toolId?res.version:x);
      V.updatesAvailable=V.tools.filter(x=>x.updateAvailable).length;
    }
  }catch(e){
    HACT[toolId]={busy:false,ok:false,msg:e.message};
  }
  renderHarnesses();
  load();loadInstalls();loadVersions();loadUsage();
}
async function runCleanConfig(toolId){
  const h=I&&I.tools?I.tools.find(x=>x.id===toolId):null;
  if(!h||!h.canCleanConfig) return;
  const runWarn=h.running?`\n\nWarning: ${h.name} appears to be running and may recreate files if left open.`:'';
  const paths=(h.configPaths&&h.configPaths.length?h.configPaths:[h.configDir]).filter(Boolean).join('\n');
  if(!confirm(`Remove leftover config for ${h.name}?\n\nWill move to ~/.ai-access-backups/ (recoverable):\n${paths}${runWarn}`)) return;
  HACT[toolId]={busy:true,msg:''};
  renderHarnesses();
  try{
    const res=await api('/api/clean_config',{tool:toolId});
    HACT[toolId]={busy:false,ok:!!res.ok,msg:res.output||'Config archived.'};
    if(res.install&&I&&I.tools) I.tools=I.tools.map(x=>x.id===toolId?res.install:x);
  }catch(e){
    HACT[toolId]={busy:false,ok:false,msg:e.message};
  }
  renderHarnesses();
  load();loadInstalls();loadUsage();loadSyncPreview();
}
async function loadSyncPreview(){
  try{
    SYNC_PREV=await api('/api/sync_preview',{policy:SYNC_POL,scope:SYNC_SCOPE});
    renderSettings();
  }catch(e){
    SYNC_MSG={ok:false,text:'Preview error: '+e.message};
    renderSettings();
  }
}
async function runSyncApply(overridePol){
  const pol=overridePol||SYNC_POL;
  let prev=SYNC_PREV;
  if(overridePol){
    prev=await api('/api/sync_preview',{policy:pol,scope:SYNC_SCOPE});
    SYNC_PREV=prev;
  }
  const chgTools=(prev&&prev.tools?prev.tools:[]).filter(r=>r.changes&&r.changes.length);
  if(!chgTools.length){SYNC_MSG={ok:true,text:'All selected harnesses already match.'};return renderSettings();}
  const summary=chgTools.map(r=>`${r.name}: `+r.changes.map(c=>`${c.key}=${c.to}`).join(', ')).join('\n');
  if(!confirm(`Apply unified settings to ${chgTools.length} harness(es)?\n\n${summary}\n\nAll edited configs are backed up to ~/.ai-access-backups first.`)) return;
  SYNC_BUSY=true;SYNC_MSG=null;renderSettings();
  try{
    const res=await api('/api/sync_apply',{policy:pol,scope:SYNC_SCOPE});
    const tot=(res.applied||[]).reduce((a,x)=>a+x.count,0);
    const errTxt=(res.errors&&res.errors.length)?('\nErrors: '+res.errors.join('; ')):'';
    SYNC_MSG={ok:!!res.ok,text:`Synced ${tot} setting(s) across ${res.applied.length} harness(es). Backups: ${res.backup}${errTxt}`};
  }catch(e){
    SYNC_MSG={ok:false,text:e.message};
  }finally{SYNC_BUSY=false;}
  load();loadSyncPreview();
}
async function exportProfile(){
  try{
    const prof=await api('/api/profile/export');
    const blob=new Blob([JSON.stringify(prof,null,2)],{type:'application/json'});
    const url=URL.createObjectURL(blob);
    const a=document.createElement('a');
    a.href=url;a.download='ai-access-profile.json';
    document.body.appendChild(a);a.click();a.remove();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
    SYNC_MSG={ok:true,text:'Exported ai-access-profile.json (secret-free settings & portable rules).'};
    renderSettings();
  }catch(e){alert('Export failed: '+e.message);}
}
async function handleImportFile(file){
  if(!file) return;
  try{
    const prof=JSON.parse(await file.text());
    const prev=await api('/api/profile/import',{profile:prof,dryRun:true,scope:SYNC_SCOPE});
    const miss=(prev.missingHarnesses||[]).map(x=>x.name);
    if(!prev.totalChanges){
      alert('No setting or rule changes needed from this profile.'+(miss.length?`\n\nInstalled on source machine but missing here: ${miss.join(', ')}`:''));
      return;
    }
    const lines=prev.tools.map(t=>{
      const s=t.settingChanges.map(c=>`${c.key}: ${c.from} → ${c.to}`);
      const r=t.ruleAdditions.map(a=>`+${a.kind}: ${a.rule}`);
      return `${t.name}: ${[...s,...r].join(', ')}`;
    }).join('\n');
    const missNote=miss.length?`\n\nNot installed here (check Harness Manager): ${miss.join(', ')}`:'';
    if(!confirm(`Import profile (${prev.totalChanges} change(s))?\n\n${lines}${missNote}\n\nAll edited configs are backed up to ~/.ai-access-backups first.`)) return;
    const res=await api('/api/profile/import',{profile:prof,dryRun:false,scope:SYNC_SCOPE});
    SYNC_MSG={ok:!!res.ok,text:`Imported ${res.appliedCount} change(s). Backups: ${res.backup}`+(res.errors&&res.errors.length?'\nErrors: '+res.errors.join('; '):'')};
    load();loadSyncPreview();
  }catch(e){alert('Import failed: '+e.message);}
}
async function runUninstall(toolId){
  const h=I&&I.tools?I.tools.find(x=>x.id===toolId):null;
  if(!h||!h.canUninstall) return;
  const runWarn=h.running?`\n\nWarning: ${h.name} appears to be running — close active sessions first.`:'';
  const detail=h.uninstallPaths&&h.uninstallPaths.length?('Files to remove:\n'+h.uninstallPaths.join('\n')):(h.uninstallCmd||'');
  if(!confirm(`Uninstall ${h.name}?\n\n${detail}\n\nYour config files and session history in ${h.configDir} will be preserved.${runWarn}`)) return;
  HACT[toolId]={busy:true,msg:''};
  renderHarnesses();
  try{
    const res=await api('/api/uninstall',{tool:toolId});
    HACT[toolId]={busy:false,ok:!!res.ok,msg:res.output||(res.ok?'Uninstalled.':'Uninstall failed.')};
    if(res.install&&I&&I.tools) I.tools=I.tools.map(x=>x.id===toolId?res.install:x);
    if(res.version&&V&&V.tools){
      V.tools=V.tools.map(x=>x.id===toolId?res.version:x);
      V.updatesAvailable=V.tools.filter(x=>x.updateAvailable).length;
    }
  }catch(e){
    HACT[toolId]={busy:false,ok:false,msg:e.message};
  }
  renderHarnesses();
  load();loadInstalls();loadVersions();loadUsage();
}
async function runCleanConfig(toolId){
  const h=I&&I.tools?I.tools.find(x=>x.id===toolId):null;
  if(!h||!h.canCleanConfig) return;
  const runWarn=h.running?`\n\nWarning: ${h.name} appears to be running and may recreate files if left open.`:'';
  const paths=(h.configPaths&&h.configPaths.length?h.configPaths:[h.configDir]).filter(Boolean).join('\n');
  if(!confirm(`Remove leftover config for ${h.name}?\n\nWill move to ~/.ai-access-backups/ (recoverable):\n${paths}${runWarn}`)) return;
  HACT[toolId]={busy:true,msg:''};
  renderHarnesses();
  try{
    const res=await api('/api/clean_config',{tool:toolId});
    HACT[toolId]={busy:false,ok:!!res.ok,msg:res.output||'Config archived.'};
    if(res.install&&I&&I.tools) I.tools=I.tools.map(x=>x.id===toolId?res.install:x);
  }catch(e){
    HACT[toolId]={busy:false,ok:false,msg:e.message};
  }
  renderHarnesses();
  load();loadInstalls();loadUsage();loadSyncPreview();
}
async function loadSyncPreview(){
  try{
    SYNC_PREV=await api('/api/sync_preview',{policy:SYNC_POL,scope:SYNC_SCOPE});
    renderSettings();
  }catch(e){
    SYNC_MSG={ok:false,text:'Preview error: '+e.message};
    renderSettings();
  }
}
async function runSyncApply(overridePol){
  const pol=overridePol||SYNC_POL;
  let prev=SYNC_PREV;
  if(overridePol){
    prev=await api('/api/sync_preview',{policy:pol,scope:SYNC_SCOPE});
    SYNC_PREV=prev;
  }
  const chgTools=(prev&&prev.tools?prev.tools:[]).filter(r=>r.changes&&r.changes.length);
  if(!chgTools.length){SYNC_MSG={ok:true,text:'All selected harnesses already match.'};return renderSettings();}
  const summary=chgTools.map(r=>`${r.name}: `+r.changes.map(c=>`${c.key}=${c.to}`).join(', ')).join('\n');
  if(!confirm(`Apply unified settings to ${chgTools.length} harness(es)?\n\n${summary}\n\nAll edited configs are backed up to ~/.ai-access-backups first.`)) return;
  SYNC_BUSY=true;SYNC_MSG=null;renderSettings();
  try{
    const res=await api('/api/sync_apply',{policy:pol,scope:SYNC_SCOPE});
    const tot=(res.applied||[]).reduce((a,x)=>a+x.count,0);
    const errTxt=(res.errors&&res.errors.length)?('\nErrors: '+res.errors.join('; ')):'';
    SYNC_MSG={ok:!!res.ok,text:`Synced ${tot} setting(s) across ${res.applied.length} harness(es). Backups: ${res.backup}${errTxt}`};
  }catch(e){
    SYNC_MSG={ok:false,text:e.message};
  }finally{SYNC_BUSY=false;}
  load();loadSyncPreview();
}
async function exportProfile(){
  try{
    const prof=await api('/api/profile/export');
    const blob=new Blob([JSON.stringify(prof,null,2)],{type:'application/json'});
    const url=URL.createObjectURL(blob);
    const a=document.createElement('a');
    a.href=url;a.download='ai-access-profile.json';
    document.body.appendChild(a);a.click();a.remove();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
    SYNC_MSG={ok:true,text:'Exported ai-access-profile.json (secret-free settings & portable rules).'};
    renderSettings();
  }catch(e){alert('Export failed: '+e.message);}
}
async function handleImportFile(file){
  if(!file) return;
  try{
    const prof=JSON.parse(await file.text());
    const prev=await api('/api/profile/import',{profile:prof,dryRun:true,scope:SYNC_SCOPE});
    const miss=(prev.missingHarnesses||[]).map(x=>x.name);
    if(!prev.totalChanges){
      alert('No setting or rule changes needed from this profile.'+(miss.length?`\n\nInstalled on source machine but missing here: ${miss.join(', ')}`:''));
      return;
    }
    const lines=prev.tools.map(t=>{
      const s=t.settingChanges.map(c=>`${c.key}: ${c.from} → ${c.to}`);
      const r=t.ruleAdditions.map(a=>`+${a.kind}: ${a.rule}`);
      return `${t.name}: ${[...s,...r].join(', ')}`;
    }).join('\n');
    const missNote=miss.length?`\n\nNot installed here (check Harness Manager): ${miss.join(', ')}`:'';
    if(!confirm(`Import profile (${prev.totalChanges} change(s))?\n\n${lines}${missNote}\n\nAll edited configs are backed up to ~/.ai-access-backups first.`)) return;
    const res=await api('/api/profile/import',{profile:prof,dryRun:false,scope:SYNC_SCOPE});
    SYNC_MSG={ok:!!res.ok,text:`Imported ${res.appliedCount} change(s). Backups: ${res.backup}`+(res.errors&&res.errors.length?'\nErrors: '+res.errors.join('; '):'')};
    load();loadSyncPreview();
  }catch(e){alert('Import failed: '+e.message);}
}
async function runUpdate(toolId, skipConfirm){
 const sTool=S&&S.tools?S.tools.find(x=>x.id===toolId):null;
 const vTool=V&&V.tools?V.tools.find(x=>x.id===toolId):null;
 if(!skipConfirm&&sTool&&sTool.running){
   if(!confirm(`${sTool.name} is currently running.\nRun ${vTool&&vTool.updateCmd?vTool.updateCmd:'update'} anyway?`)) return;
 }
 UPD[toolId]={busy:true,msg:''};
 renderAgents();
 renderHarnesses();
 try{
   const res=await api('/api/update',{tool:toolId});
   const changed=res.before&&res.after&&res.before!==res.after?`Updated ${res.before} → ${res.after}`:(res.ok?'Done'+(res.after?' (v'+res.after+')':''):(res.output||'Update failed'));
   UPD[toolId]={busy:false,ok:!!res.ok,msg:res.ok?changed:(res.output||changed)};
   if(res.version&&V&&V.tools){
     V.tools=V.tools.map(x=>x.id===toolId?res.version:x);
     V.updatesAvailable=V.tools.filter(x=>x.updateAvailable).length;
   }
 }catch(e){
   UPD[toolId]={busy:false,ok:false,msg:e.message};
 }
 renderAgents();
 renderHarnesses();
 load();
 loadInstalls();
}
document.addEventListener('click',async e=>{const t=e.target;
 if(t.dataset.tab){
   TAB=t.dataset.tab;
   document.querySelectorAll('.tab').forEach(b=>b.classList.toggle('on',b.dataset.tab===TAB));
   document.getElementById('view-overview').classList.toggle('hide',TAB!=='overview');
   document.getElementById('view-settings').classList.toggle('hide',TAB!=='settings');
   document.getElementById('view-harnesses').classList.toggle('hide',TAB!=='harnesses');
   if(TAB==='settings'){renderSettings();loadSyncPreview();}
   if(TAB==='harnesses') renderHarnesses();
   return;
 }
 if(t.id==='toggleUninst'||t.id==='toggleUninstSettings'){HIDE_UNINST=!HIDE_UNINST;render();return}
 if(t.id==='refreshInstalls'){return loadInstalls()}
 if(t.dataset.inst){return runInstall(t.dataset.inst)}
 if(t.dataset.uninst){return runUninstall(t.dataset.uninst)}
 if(t.dataset.cleancfg){return runCleanConfig(t.dataset.cleancfg)}
 if(t.dataset.preset){
   const map={strict:{approval:'strict',sandbox:'on',privacy:'max'},balanced:{approval:'balanced',sandbox:'on',privacy:'max'},permissive:{approval:'permissive',sandbox:'on',privacy:'max'}};
   if(map[t.dataset.preset]){SYNC_POL={...map[t.dataset.preset]};SYNC_MSG=null;loadSyncPreview();}
   return;
 }
 if(t.id==='privacyLockAll'){
   SYNC_POL={...SYNC_POL,privacy:'max'};
   return runSyncApply(SYNC_POL);
 }
 if(t.id==='applySync'){return runSyncApply(null)}
 if(t.id==='exportProfile'){return exportProfile()}
 if(t.id==='importProfile'){const fi=document.getElementById('importFile');if(fi){fi.value='';fi.click();}return}
 if(t.dataset.stool){STOOL=t.dataset.stool;return renderSettings()}
 const stRow=t.closest('tr[data-strow]');
 if(stRow){const id=stRow.dataset.strow;STOOL=(STOOL===id?'all':id);return renderSettings()}
 if(t.id==='refreshUsage'){return loadUsage()}
 if(t.id==='refreshVersions'){return loadVersions()}
 if(t.id==='refreshAll'){load();loadUsage();loadVersions();loadInstalls();return}
 if(t.dataset.pick){TOOL=(TOOL===t.dataset.pick?'all':t.dataset.pick);return render()}
 if(t.id==='updateAll'){
   const avail=(V&&V.tools?V.tools:[]).filter(x=>x.updateAvailable&&x.canUpdate);
   if(!avail.length) return;
   const running=avail.filter(x=>S&&S.tools&&S.tools.some(s=>s.id===x.id&&s.running)).map(x=>x.name);
   if(running.length&&!confirm(`Currently running: ${running.join(', ')}.\nUpdate ${avail.map(x=>x.name).join(', ')} now?`)) return;
   for(const x of avail){await runUpdate(x.id,true);}
   return loadVersions();
 }
 if(t.dataset.upd){return runUpdate(t.dataset.upd,false)}
 if(t.dataset.tool){TOOL=t.dataset.tool;return render()}
 if(t.dataset.f){F=t.dataset.f;document.querySelectorAll('[data-f]').forEach(b=>b.classList.toggle('on',b===t));return render()}
 try{
  if(t.dataset.open){await api('/api/open',{tool:t.dataset.open});return}
  if(t.dataset.priv){await api('/api/open_privacy',{tool:t.dataset.priv});return}
  if(t.dataset.distelem){
    const id=t.dataset.distelem;
    const sTool=S&&S.tools?S.tools.find(x=>x.id===id):null;
    const hint=sTool&&sTool.privacy&&sTool.privacy.disableHint?sTool.privacy.disableHint:`Disable local telemetry for ${id}?`;
    let extra='';
    if(id==='claude') extra='\n\nAfter applying, restart any open Claude CLI sessions and reload VS Code (if open), then verify with: claude auth status';
    else if(id==='vscode'&&sTool&&sTool.running) extra='\n\nNote: VS Code is running — restart/reload VS Code after applying so the setting takes effect cleanly.';
    if(confirm(hint+extra)){
      await api('/api/disable_telemetry',{tool:id});
      load();
    }
    return;
  }
  if(t.id==='prune'){
    const groups=S.tools.filter(x=>TOOL==='all'||x.id===TOOL).map(x=>({tool:x.id,paths:x.projects.filter(p=>!p.exists&&p.forgettable).map(p=>p.path)})).filter(g=>g.paths.length);
    const lines=groups.flatMap(g=>g.paths.map(p=>g.tool+'  '+p));
    const notes=[];
    if(groups.some(g=>g.tool==='grok')) notes.push('Grok session folders for missing paths are backed up to ~/.ai-access-backups.');
    if(groups.some(g=>g.tool==='opencode')) notes.push('OpenCode sessions and DB records for missing paths are backed up to ~/.ai-access-backups.');
    if(groups.some(g=>g.tool==='vscode')){
      notes.push('VS Code Workspace Trust entries are backed up to ~/.ai-access-backups.');
      if(S.tools.some(x=>x.id==='vscode'&&x.running)) notes.push('Note: VS Code is running — quit it first so it does not overwrite state.vscdb.');
    }
    if(groups.some(g=>g.tool==='copilot')) notes.push('Copilot CLI sessions and config entries for missing paths are backed up to ~/.ai-access-backups.');
    const note=notes.length?'\n\n'+notes.join('\n'):'';
    if(confirm('Forget '+lines.length+' missing folder(s)?\n\n'+lines.join('\n')+note)){
      for(const g of groups) await api('/api/forget',g); load();
    } return;
  }
  if(t.dataset.addrule){
    const id=t.dataset.addrule;
    const kEl=document.querySelector(`select[data-akind="${id}"]`);
    const rEl=document.querySelector(`input[data-arule="${id}"]`);
    const kind=kEl?kEl.value:'', rule=rEl?rEl.value.trim():'';
    if(!rule) return;
    await api('/api/add_rule',{tool:id,kind,rule});
    load();
    return;
  }
  if(t.dataset.rm){
    const row=t.closest('.row'); const tool=t.dataset.rtool?decodeURIComponent(t.dataset.rtool):(row&&row.dataset.tool?row.dataset.tool:(TOOL==='all'?null:TOOL));
    const file=decodeURIComponent(t.dataset.file), kind=decodeURIComponent(t.dataset.kind), rule=decodeURIComponent(t.dataset.rule);
    const toolId=tool||S.tools.find(x=>x.globals.some(g=>g.file===file)||x.projects.some(p=>(p.files||[]).some(f=>f.file===file))).id;
    if(confirm('Remove '+kind+' rule\n'+rule+'\nfrom '+file+'?')){await api('/api/remove_rule',{tool:toolId,file,kind,rule});load()}
    return;
  }
  const row=t.closest('.row'); if(!row) return;
  const tool=row.dataset.tool, p=decodeURIComponent(row.dataset.p||'');
  if(t.dataset.a==='trust'){
    if(confirm('Trust '+p+'?\nThis writes ~/.grok/trusted_folders.toml, the same file Grok uses.\nGrok will load this folder\'s project hooks, instructions, and MCP servers.\nAlways-approve stays as it is.')){await api('/api/trust',{tool,path:p});load()} return;
  }
  if(t.dataset.a==='untrust'){
    const toolObj=S.tools.find(x=>x.id===tool);
    const vscWarn=toolObj&&toolObj.running?'\n\nNote: VS Code is currently running and may overwrite state.vscdb on exit unless you quit it first.':'';
    const msg={
      claude:'Untrust '+p+'?\nYou will see the trust prompt again next time.',
      grok:'Record '+p+' as not trusted?\nGrok keeps that decision and will not ask again until you Forget it.',
      antigravity:'Remove Antigravity trust for '+p+'?\nAntigravity CLI will ask the next time you open this folder.',
      codex:'Remove Codex trust for '+p+'?\nChatGPT will ask the next time you open this folder.',
      opencode:'Remove OpenCode project registration for '+p+'?\nSession history in opencode.db is left in place.',
      vscode:'Remove VS Code Workspace Trust for '+p+'?\nVS Code will ask again next time you open this folder.'+vscWarn,
      copilot:'Remove Copilot CLI trust for '+p+'?\nCopilot CLI will ask again next time you open this folder. Session history is left in place.',
      ollama:'Clear Ollama working_dir ('+p+') in db.sqlite?\nModels are untouched.',
      gemini:'Remove Gemini CLI trust for '+p+'?\nGemini CLI will ask again next time you open this folder.',
      cursor:'Remove Cursor Workspace Trust for '+p+'?\nCursor will ask again next time you open this folder.'
    }[tool]||('Untrust '+p+'?');
    if(confirm(msg)){await api('/api/untrust',{tool,path:p});load()} return;
  }
  if(t.dataset.a==='forget'){
    const toolObj=S.tools.find(x=>x.id===tool);
    const proj=toolObj&&toolObj.projects.find(x=>x.path===p);
    const grokSession=tool==='grok'&&proj&&(proj.source==='opened'||!proj.exists);
    let msg='Forget '+p+'?\nThis removes its saved trust entry. Session transcripts are left in place.';
    if(grokSession) msg='Forget '+p+'?\nThis moves its Grok session folder from ~/.grok/sessions into ~/.ai-access-backups (and removes any saved trust entry).';
    else if(tool==='opencode'&&proj&&!proj.exists) msg='Forget '+p+'?\nThis removes its OpenCode project records and session history from opencode.db (backed up to ~/.ai-access-backups first).';
    else if(tool==='opencode') msg='Forget '+p+'?\nThis removes its OpenCode project registration from opencode.db. Session history is left in place.';
    else if(tool==='vscode') msg='Forget '+p+'?\nThis removes it from VS Code Workspace Trust (backed up to ~/.ai-access-backups first).'+(toolObj&&toolObj.running?'\n\nNote: VS Code is currently running and may overwrite state.vscdb on exit unless you quit it first.':'');
    else if(tool==='cursor') msg='Forget '+p+'?\nThis removes it from Cursor Workspace Trust (backed up to ~/.ai-access-backups first).'+(toolObj&&toolObj.running?'\n\nNote: Cursor is currently running and may overwrite state.vscdb on exit unless you quit it first.':'');
    else if(tool==='ollama') msg='Clear Ollama working_dir ('+p+') in db.sqlite? Backed up to ~/.ai-access-backups first.';
    else if(tool==='gemini') msg='Remove '+p+' from ~/.gemini/trustedFolders.json? Backed up to ~/.ai-access-backups first.';
    else if(tool==='copilot'&&proj&&!proj.exists) msg='Forget '+p+'?\nThis removes any saved Copilot CLI trust entry and moves its session folder(s) from ~/.copilot/session-state into ~/.ai-access-backups.';
    else if(tool==='copilot') msg='Forget '+p+'?\nThis removes its saved trust entry from ~/.copilot/config.json. Session history is left in place.';
    if(confirm(msg)){await api('/api/forget',{tool,paths:[p]});load()} return;
  }
  if(t.closest('.head')){const key=tool?tool+'::'+p:p; open.has(key)?open.delete(key):open.add(key); row.classList.toggle('open')}
 }catch(err){alert(err.message)}});
document.addEventListener('change',async e=>{
  const t=e.target;
  if(t.id==='importFile'){return handleImportFile(t.files&&t.files[0]);}
  if(t.dataset&&t.dataset.sync){
    const k=t.dataset.sync;
    if(k==='scope') SYNC_SCOPE=t.value;
    else SYNC_POL={...SYNC_POL,[k]:t.value};
    SYNC_MSG=null;
    return loadSyncPreview();
  }
  if(!t.dataset||!t.dataset.setTool) return;
  const tool=t.dataset.setTool, key=t.dataset.setKey;
  const sTool=S&&S.tools?S.tools.find(x=>x.id===tool):null;
  const ctrl=sTool&&sTool.settings&&sTool.settings.controls?sTool.settings.controls.find(c=>c.key===key):null;
  let val=t.value;
  if(ctrl&&ctrl.type==='bool') val=(val==='true');
  if(ctrl&&isRiskyVal(val,ctrl.warn)){
    if(!confirm(`Change ${sTool.name} "${ctrl.label}" to "${val}"?\n\nThis reduces confirmation or safety restrictions.`)){
      renderSettings();
      return;
    }
  }
  try{
    await api('/api/set_setting',{tool,key,value:val});
    load();
    loadSyncPreview();
  }catch(err){
    alert(err.message);
    renderSettings();
  }
});
document.getElementById('q').oninput=render;load();loadUsage();loadVersions();loadInstalls();loadSyncPreview();setInterval(()=>{if(!document.hidden)load()},10000);addEventListener('focus',load);
</script></body></html>"""


def start_server(monitor: Monitor, port: int = 0):
    token = secrets.token_urlsafe(16)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json"):
            b = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            try:
                self.end_headers()
                self.wfile.write(b)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _ok_origin(self):
            host = self.headers.get("Host", "")
            return host.split(":")[0] in ("127.0.0.1", "localhost")

        def do_GET(self):
            u = urlparse(self.path)
            if not self._ok_origin():
                return self._send(403, '{"error":"bad host"}')
            if u.path == "/":
                if parse_qs(u.query).get("token", [""])[0] != token:
                    return self._send(403, "Open the URL printed in the terminal.", "text/plain")
                return self._send(200, PAGE, "text/html")
            if u.path == "/api/state":
                if self.headers.get("X-Token") != token:
                    return self._send(403, '{"error":"bad token"}')
                return self._send(200, json.dumps(monitor.scan()))
            if u.path == "/api/usage":
                if self.headers.get("X-Token") != token:
                    return self._send(403, '{"error":"bad token"}')
                return self._send(200, json.dumps(monitor.usage()))
            if u.path == "/api/versions":
                if self.headers.get("X-Token") != token:
                    return self._send(403, '{"error":"bad token"}')
                return self._send(200, json.dumps(monitor.versions()))
            if u.path == "/api/installs":
                if self.headers.get("X-Token") != token:
                    return self._send(403, '{"error":"bad token"}')
                return self._send(200, json.dumps(monitor.installs()))
            if u.path == "/api/profile/export":
                if self.headers.get("X-Token") != token:
                    return self._send(403, '{"error":"bad token"}')
                return self._send(200, json.dumps(monitor.export_profile(), indent=2))
            self._send(404, '{"error":"not found"}')

        def do_POST(self):
            if not self._ok_origin() or self.headers.get("X-Token") != token:
                return self._send(403, '{"error":"forbidden"}')
            try:
                n = int(self.headers.get("Content-Length", 0) or 0)
                if n > 1_000_000:
                    return self._send(413, '{"error":"body too large"}')
                body = json.loads(self.rfile.read(n) or b"{}")
                p = urlparse(self.path).path
                if p == "/api/trust":
                    changed = monitor.trust(body["tool"], body["path"])
                elif p == "/api/untrust":
                    changed = monitor.untrust(body["tool"], body["path"])
                elif p == "/api/forget":
                    changed = monitor.forget(body["tool"], list(body["paths"]))
                elif p == "/api/remove_rule":
                    changed = monitor.remove_rule(body["tool"], body["file"], body["kind"], body["rule"])
                elif p == "/api/open":
                    open_app(body["tool"])
                    changed = 1
                elif p == "/api/open_privacy":
                    changed = monitor.open_privacy(body["tool"])
                elif p == "/api/disable_telemetry":
                    changed = monitor.disable_telemetry(body["tool"])
                elif p == "/api/set_setting":
                    changed = monitor.set_setting(body["tool"], body["key"], body["value"])
                elif p == "/api/add_rule":
                    changed = monitor.add_rule(body["tool"], body["kind"], body["rule"])
                elif p == "/api/update":
                    res = monitor.update_tool(body["tool"])
                    return self._send(200, json.dumps(res))
                elif p == "/api/install":
                    res = monitor.install_tool(body["tool"])
                    return self._send(200, json.dumps(res))
                elif p == "/api/uninstall":
                    res = monitor.uninstall_tool(body["tool"])
                    return self._send(200, json.dumps(res))
                elif p == "/api/clean_config":
                    res = monitor.clean_config(body["tool"])
                    return self._send(200, json.dumps(res))
                elif p == "/api/sync_preview":
                    res = monitor.sync_preview(body.get("policy") or {}, body.get("scope", "active"), body.get("tools"))
                    return self._send(200, json.dumps(res))
                elif p == "/api/sync_apply":
                    res = monitor.apply_unified_policy(body.get("policy") or {}, body.get("scope", "active"), body.get("tools"))
                    return self._send(200, json.dumps(res))
                elif p == "/api/profile/import":
                    res = monitor.import_profile(body.get("profile") or {}, bool(body.get("dryRun", False)), body.get("scope", "active"))
                    return self._send(200, json.dumps(res))
                else:
                    return self._send(404, '{"error":"not found"}')
                self._send(200, json.dumps({"changed": changed, "backup": str(monitor.backups.root)}))
            except Exception as e:
                self._send(400, json.dumps({"error": f"{type(e).__name__}: {e}"}))

    class Srv(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request, client_address):
            if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
                return
            super().handle_error(request, client_address)

    srv = Srv(("127.0.0.1", port), H)
    url = f"http://127.0.0.1:{srv.server_address[1]}/?token={token}"
    return srv, url


def serve(monitor: Monitor, port: int, open_browser: bool):
    srv, url = start_server(monitor, port)
    print(f"Dashboard: {url}\nCtrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


def print_summary(state):
    for tool in state["tools"]:
        print(f"\n{tool['name']}" + (f"  [{tool['mode']}]" if tool["mode"] else ""))
        for w in tool["warnings"]:
            print(f"  ! {w}")
        if not tool["projects"] and not tool["globals"]:
            print("  (no folders)")
        for g in tool["globals"]:
            n = sum(len(v) for v in g["rules"].values())
            print(f"  {'global':10} {n:3} rules  {g['file']}")
        for p in tool["projects"]:
            n = sum(len(v) for f in p["files"] for v in f["rules"].values())
            flag = "MISSING" if not p["exists"] else p["trustLabel"]
            wide = " wide" if p["wide"] and p["trusted"] else ""
            print(f"  {flag:10} {n:3} rules  {p['path']}{wide}")


def print_usage(state):
    print(f"Usage checked at {state['checkedAt']}")
    for t in state["tools"]:
        hdr = f"\n{t['name']} [{t['status']}] ({t['source']})"
        if t.get("plan"):
            hdr += f" plan={t['plan']}"
        print(hdr)
        if t.get("updatedAt"):
            print(f"  updated: {t['updatedAt']}")
        for lim in t.get("limits") or []:
            if lim.get("reset"):
                print(f"  - {lim['label']}: {lim.get('resetsAt') or 'reset'}")
            elif lim.get("usedPct") is not None:
                rem = lim.get("remainingPct")
                res = f" · resets {lim['resetsAt']}" if lim.get("resetsAt") else ""
                print(f"  - {lim['label']}: {lim['usedPct']:.0f}% used ({rem:.0f}% left){res}")
        for st in t.get("stats") or []:
            print(f"  - {st['label']}: {st['value']}")
        if t.get("note"):
            print(f"  ! {t['note']}")


def print_versions(state):
    print(f"Versions checked at {state['checkedAt']} (updates available: {state['updatesAvailable']})")
    for t in state["tools"]:
        cur = t["installed"] or "not found"
        lat = f" -> latest {t['latest']}" if t.get("latest") else ""
        flag = " [UPDATE]" if t.get("updateAvailable") else ""
        print(f"\n{t['name']}: {cur}{lat}{flag} ({t['source']})")
        if t.get("note"):
            print(f"  ! {t['note']}")


def print_privacy(state):
    print(f"Privacy checked at {state['checkedAt']}")
    for t in state["tools"]:
        print(f"\n{t['name']} [{t['status']}: {t['label']}]")
        print(f"  training:  {t['training']}")
        if t.get("telemetry"):
            print(f"  telemetry: {t['telemetry']}")
        for d in t.get("details") or []:
            print(f"  - {d}")
        if t.get("portalUrl"):
            print(f"  portal:    {t['portalUrl']}")


def print_installs(state):
    pms = ", ".join(k for k, v in (state.get("pkgManagers") or {}).items() if v) or "none"
    print(f"Installs checked at {state['checkedAt']} (platform={state.get('platform')}, pkgManagers={pms})")
    for t in state["tools"]:
        st = f"installed ({t['method']})" if t["installed"] else "not installed"
        print(f"\n{t['name']}: {st}")
        if t.get("cliPath"):
            res = t.get("resolvedPath")
            diff = (res.lower() != t["cliPath"].lower()) if state.get("platform") == "win32" else (res != t["cliPath"])
            extra = f" -> {res}" if res and diff else ""
            print(f"  binary:    {t['cliPath']}{extra}")
        if t.get("configDir"):
            cfg_tag = "exists" if t.get("configExists") else "none"
            print(f"  config:    {t['configDir']} ({cfg_tag})")
        if t["installed"] and t.get("canUninstall") and t.get("uninstallCmd"):
            print(f"  uninstall: {t['uninstallCmd']}")
        elif not t["installed"] and t.get("canInstall") and t.get("installCmd"):
            print(f"  install:   {t['installCmd']}")
        if t.get("note"):
            print(f"  ! {t['note']}")


def main():
    ap = argparse.ArgumentParser(description="Folder trust, usage, version, privacy, settings sync & install monitor for Claude, Grok, Antigravity, Codex, OpenCode, VS Code, Copilot CLI, Ollama, oMLX, Gemini CLI, Cursor, and LM Studio")
    ap.add_argument("--list", action="store_true", help="print summary and exit")
    ap.add_argument("--usage", action="store_true", help="print usage/quota summary and exit")
    ap.add_argument("--versions", action="store_true", help="check CLI versions & updates and exit")
    ap.add_argument("--privacy", action="store_true", help="check model-training & telemetry privacy settings and exit")
    ap.add_argument("--installs", action="store_true", help="check harness install status & uninstall methods and exit")
    ap.add_argument("--export-profile", action="store_true", help="export portable secret-free JSON profile and exit")
    ap.add_argument("--apply-policy", choices=tuple(UNIFIED_PRESETS), help="sync a unified security posture across harnesses")
    ap.add_argument("--prune", action="store_true", help="forget folders that no longer exist")
    ap.add_argument("--yes", action="store_true", help="with --prune/--apply-policy: skip confirmation")
    ap.add_argument("--tool", choices=sorted(TOOL_IDS), help="limit --list/--usage/--versions/--privacy/--installs/--prune to one tool")
    ap.add_argument("--port", type=int, default=0, help="port for dashboard (default: random)")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--home", type=Path, default=Path.home(), help=argparse.SUPPRESS)
    a = ap.parse_args()
    monitor = Monitor(a.home)

    if a.export_profile:
        print(json.dumps(monitor.export_profile(), indent=2))
        return 0
    if a.apply_policy:
        pol = UNIFIED_PRESETS[a.apply_policy]
        tool_ids = [a.tool] if a.tool else None
        prev = monitor.sync_preview(pol, scope="active", tool_ids=tool_ids)
        if not prev["totalChanges"]:
            print(f"All selected harnesses already match '{a.apply_policy}' posture.")
            return 0
        print(f"Unified policy '{a.apply_policy}' changes ({prev['totalChanges']}):")
        for t in prev["tools"]:
            if t["changes"]:
                diff = ", ".join(f"{c['key']}: {c['from']} -> {c['to']}" for c in t["changes"])
                print(f"  {t['name']}: {diff}")
        if a.yes or input(f"\nApply {prev['totalChanges']} change(s)? [y/N] ").lower() == "y":
            res = monitor.apply_unified_policy(pol, scope="active", tool_ids=tool_ids)
            tot = sum(x["count"] for x in res["applied"])
            print(f"Applied {tot} change(s). Backup in {res['backup']}")
            if res["errors"]:
                for err in res["errors"]:
                    print(f"  ! {err}")
        return 0
    if a.installs:
        print_installs(monitor.installs(a.tool))
        return 0
    if a.privacy:
        print_privacy(monitor.privacy(a.tool))
        return 0
    if a.versions:
        print_versions(monitor.versions(a.tool))
        return 0
    if a.usage:
        print_usage(monitor.usage(a.tool))
        return 0
    if a.list:
        state = monitor.scan()
        if a.tool:
            state["tools"] = [t for t in state["tools"] if t["id"] == a.tool]
        print_summary(state)
        return 0
    if a.prune:
        miss = monitor.missing(a.tool)
        if not miss:
            print("No missing folders.")
            return 0
        print("Folders that no longer exist:")
        for tool, path in miss:
            print(f"  {tool:8} {path}")
        if a.yes or input(f"\nForget these {len(miss)}? [y/N] ").lower() == "y":
            total = 0
            by = {}
            for tool, path in miss:
                by.setdefault(tool, []).append(path)
            for tool, paths in by.items():
                total += monitor.forget(tool, paths)
            print(f"Forgot {total}. Backup in {monitor.backups.root}")
        return 0
    serve(monitor, a.port, not a.no_browser)
    return 0


if __name__ == "__main__":
    sys.exit(main())
