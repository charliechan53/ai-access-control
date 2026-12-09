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
TOOL_IDS = ("claude", "grok", "antigravity", "codex", "opencode", "vscode", "copilot")
APPS = {
    "claude": "Claude",
    "grok": "Grok Bot",
    "antigravity": "Antigravity",
    "codex": "ChatGPT",
    "opencode": "OpenCode",
    "vscode": "Visual Studio Code",
}


def _win_app_exe(tool_id: str) -> str | None:
    if sys.platform != "win32" or tool_id != "vscode":
        return None
    for base in (os.environ.get("LOCALAPPDATA"), os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
        if not base:
            continue
        exe = Path(base) / "Programs" / "Microsoft VS Code" / "Code.exe"
        if exe.is_file():
            return str(exe)
        exe2 = Path(base) / "Microsoft VS Code" / "Code.exe"
        if exe2.is_file():
            return str(exe2)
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
        ]
        if os.environ.get("APPDATA"):
            dirs.append(Path(os.environ["APPDATA"]) / "npm")
        if os.environ.get("LOCALAPPDATA"):
            dirs.append(Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Microsoft VS Code" / "bin")
        for d in dirs:
            for ext in (".exe", ".cmd", ".bat"):
                cand = d / f"{name}{ext}"
                if cand.is_file():
                    return str(cand)
        return None
    for cand in (
        home / ".local" / "bin" / name,
        home / ".opencode" / "bin" / name,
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


# ---------- tools ----------
class ClaudeTool:
    id = "claude"
    name = "Claude Code"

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
        return {
            "id": self.id,
            "name": self.name,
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


class GrokTool:
    id = "grok"
    name = "Grok"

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


class AntigravityTool:
    id = "antigravity"
    name = "Antigravity"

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
        shared, _ = load_json(self.shared_config)
        editable = err is None and (data is None or isinstance(data, dict))
        model = data.get("model") if isinstance(data, dict) and isinstance(data.get("model"), str) else "default"
        us = shared.get("userSettings") if isinstance(shared, dict) and isinstance(shared.get("userSettings"), dict) else {}
        sb = "enabled" if us.get("sandboxEnabledAtV2Migration") else "default"
        return _settings_pack(
            model,
            sb,
            editable=editable,
            controls=[],
            add_rule_kinds=ANTIGRAVITY_KINDS if editable else [],
            rule_placeholder="e.g. Bash(git status)",
        )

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


class CodexTool:
    id = "codex"
    name = "GPT (Codex)"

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


class OpenCodeTool:
    id = "opencode"
    name = "OpenCode"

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


class VSCodeTool:
    id = "vscode"
    name = "VS Code"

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


class CopilotTool:
    id = "copilot"
    name = "Copilot CLI"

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
            raise RuntimeError(f"Update already in progress for {tool.name}")
        try:
            return tool.update()
        finally:
            lk.release()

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
</div>
<div id="view-overview">
<div id="updateBanner" class="ubanner"></div>
<div id="warn"></div>
<div class="sec"><b>Agents · versions &amp; usage</b><span class="mut" id="asub">Checking…</span></div>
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
</main><script>
const T=new URLSearchParams(location.search).get('token');
let S=null, U=null, V=null, F='all', TOOL='all', TAB='overview', STOOL='all', SQ='', open=new Set(), UPD={};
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
 const tools=S.tools.filter(t=>TOOL==='all'||t.id===TOOL);
 document.getElementById('sub').textContent='Refreshed '+S.scannedAt+' · backups '+S.backupDir;
 renderWarnings(S.tools);
 const all=S.tools.flatMap(t=>t.projects);
 const shown=tools.flatMap(t=>t.projects);
 document.getElementById('stats').innerHTML=[
  ['Folders',all.length],
  ['Trusted',all.filter(p=>p.trusted&&p.exists).length],
  ['Missing',all.filter(p=>!p.exists).length],
  ['Wide',all.filter(p=>p.wide&&p.trusted).length],
  ['Rules',S.tools.reduce((a,t)=>a+t.projects.reduce((b,p)=>b+nRules(p.files),0)+nRules(t.globals),0)]
 ].map(([a,b])=>`<span class="stat-pill"><b>${b}</b><span class="mut">${a}</span></span>`).join('');
 document.getElementById('tools').innerHTML=['all',...S.tools.map(t=>t.id)].map(id=>{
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
  const sumCls=(v)=>/bypass|yolo|allow-all|always-approve|autopilot|danger|auto|off/i.test(String(v||''))?'t-wide':'t-ok';
  const matrixRows=S.tools.map(t=>{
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

  const filterBtns=['all',...S.tools.map(t=>t.id)].map(id=>{
    const name=id==='all'?'All harnesses':S.tools.find(x=>x.id===id).name;
    return `<button data-stool="${id}" class="${STOOL===id?'on':''}">${esc(name)}</button>`;
  }).join('');

  const sq=SQ.toLowerCase();
  const shown=S.tools.filter(t=>STOOL==='all'||t.id===STOOL);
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

  el.innerHTML=`
    <div class="sec"><b>All harnesses · centralized permissions summary</b><span class="mut">Click a row to filter</span></div>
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
 const shownIds=ids.filter(id=>TOOL==='all'||id===TOOL);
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
let busy=false, uBusy=false, vBusy=false;
async function load(){if(busy)return;busy=true;try{S=await api('/api/state');render()}catch(e){document.getElementById('sub').textContent='Error: '+e.message}finally{busy=false}}
async function loadUsage(){if(uBusy)return;uBusy=true;const btn=document.getElementById('refreshUsage');if(btn)btn.disabled=true;try{U=await api('/api/usage');renderAgents()}catch(e){document.getElementById('asub').textContent='Usage error: '+e.message}finally{uBusy=false;if(btn)btn.disabled=false}}
async function loadVersions(){if(vBusy)return;vBusy=true;const btn=document.getElementById('refreshVersions');if(btn)btn.disabled=true;try{V=await api('/api/versions');renderAgents()}catch(e){document.getElementById('asub').textContent='Version error: '+e.message}finally{vBusy=false;if(btn)btn.disabled=false}}
async function runUpdate(toolId, skipConfirm){
 const sTool=S&&S.tools?S.tools.find(x=>x.id===toolId):null;
 const vTool=V&&V.tools?V.tools.find(x=>x.id===toolId):null;
 if(!skipConfirm&&sTool&&sTool.running){
   if(!confirm(`${sTool.name} is currently running.\nRun ${vTool&&vTool.updateCmd?vTool.updateCmd:'update'} anyway?`)) return;
 }
 UPD[toolId]={busy:true,msg:''};
 renderAgents();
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
 load();
}
document.addEventListener('click',async e=>{const t=e.target;
 if(t.dataset.tab){
   TAB=t.dataset.tab;
   document.querySelectorAll('.tab').forEach(b=>b.classList.toggle('on',b.dataset.tab===TAB));
   document.getElementById('view-overview').classList.toggle('hide',TAB!=='overview');
   document.getElementById('view-settings').classList.toggle('hide',TAB!=='settings');
   if(TAB==='settings') renderSettings();
   return;
 }
 if(t.dataset.stool){STOOL=t.dataset.stool;return renderSettings()}
 const stRow=t.closest('tr[data-strow]');
 if(stRow){const id=stRow.dataset.strow;STOOL=(STOOL===id?'all':id);return renderSettings()}
 if(t.id==='refreshUsage'){return loadUsage()}
 if(t.id==='refreshVersions'){return loadVersions()}
 if(t.id==='refreshAll'){load();loadUsage();loadVersions();return}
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
      copilot:'Remove Copilot CLI trust for '+p+'?\nCopilot CLI will ask again next time you open this folder. Session history is left in place.'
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
    else if(tool==='copilot'&&proj&&!proj.exists) msg='Forget '+p+'?\nThis removes any saved Copilot CLI trust entry and moves its session folder(s) from ~/.copilot/session-state into ~/.ai-access-backups.';
    else if(tool==='copilot') msg='Forget '+p+'?\nThis removes its saved trust entry from ~/.copilot/config.json. Session history is left in place.';
    if(confirm(msg)){await api('/api/forget',{tool,paths:[p]});load()} return;
  }
  if(t.closest('.head')){const key=tool?tool+'::'+p:p; open.has(key)?open.delete(key):open.add(key); row.classList.toggle('open')}
 }catch(err){alert(err.message)}});
document.addEventListener('change',async e=>{
  const t=e.target;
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
  }catch(err){
    alert(err.message);
    renderSettings();
  }
});
document.getElementById('q').oninput=render;load();loadUsage();loadVersions();setInterval(()=>{if(!document.hidden)load()},10000);addEventListener('focus',load);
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


def main():
    ap = argparse.ArgumentParser(description="Folder trust, usage, version & privacy monitor for Claude, Grok, Antigravity, GPT/Codex, OpenCode, VS Code, and Copilot CLI")
    ap.add_argument("--list", action="store_true", help="print summary and exit")
    ap.add_argument("--usage", action="store_true", help="print usage/quota summary and exit")
    ap.add_argument("--versions", action="store_true", help="check CLI versions & updates and exit")
    ap.add_argument("--privacy", action="store_true", help="check model-training & telemetry privacy settings and exit")
    ap.add_argument("--prune", action="store_true", help="forget folders that no longer exist")
    ap.add_argument("--yes", action="store_true", help="with --prune: skip confirmation")
    ap.add_argument("--tool", choices=sorted(TOOL_IDS), help="limit --list/--usage/--versions/--privacy/--prune to one tool")
    ap.add_argument("--port", type=int, default=0, help="port for dashboard (default: random)")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--home", type=Path, default=Path.home(), help=argparse.SUPPRESS)
    a = ap.parse_args()
    monitor = Monitor(a.home)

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
