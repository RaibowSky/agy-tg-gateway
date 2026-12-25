"""File guard: an agy PreToolUse hook that makes agy ask before touching files it should not.

`agy acp` runs its built-in file tools without any permission request, even outside the workspace
(google-antigravity/antigravity-cli#2459), so the Gateway's approval gate never sees them. This hook
answers `force_ask` for those calls; agy then sends a normal permission request, which the gate handles.

    python file_guard.py --install     add the hook to ~/.gemini/config/hooks.json
    python file_guard.py --check       is it installed, and does it answer?
    python file_guard.py --uninstall   remove it again

agy runs this file once per tool call, so it uses the standard library only. agy lets a call through
when a hook fails, so every error in here must still end in an answer.
"""

import json
import os
import re
import subprocess
import sys
import time
from typing import Any, Optional
from urllib.parse import urlsplit
from urllib.request import url2pathname

HOOK_NAME = "agy-tg-gateway-file-guard"

SENSITIVE_PATH_TOKENS = (
    ".env",
    "gemini.md",
    "claude.md",
    "mcp_config",
    ".ssh",
    ".aws",
    ".gnupg",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "credentials.json",
    "token.json",
    ".git/config",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".kube/",
    ".docker/config.json",
)
# Key and certificate files, matched as a file name ending (so `event.keys` or `a.keyboard` do not hit).
SENSITIVE_FILE_RE = re.compile(r"[\w-]\.(pem|key|p12|pfx|kdbx)(?![\w.])", re.IGNORECASE)

# Folders inside a workspace whose files make agy or git run commands (hooks, MCP servers).
CONTROL_DIRS = frozenset({".agents", ".agent", ".gemini", ".git"})

# agy's own folders under ~/.gemini that it reads, or keeps its plans and scratch files in, all the time.
_OWN_READ = ("antigravity-cli/mcp", "antigravity-cli/skills", "antigravity-cli/builtin", "antigravity-cli/brain",
             "config/skills", "config/plugins")
_OWN_WRITE = ("antigravity-cli/brain",)

_FILE_TOOL_RE = re.compile(r"^(read|view|write|edit|replace|multi_replace|delete|move|create)_", re.IGNORECASE)
_READ_TOOL_RE = re.compile(r"^(read|view|list|find|grep|search|glob)", re.IGNORECASE)
_PATH_KEY_RE = re.compile(r"path|file|dir|folder|uri", re.IGNORECASE)
# These already go through a permission request of their own.
_GATED_TOOL_RE = re.compile(r"^(run_command|call_mcp_tool|mcp_.*|browser_.*|read_resource|list_resources)$")


def contains_sensitive_path(text: str) -> Optional[str]:
    lowered = text.lower().replace("\\", "/")
    for token in SENSITIVE_PATH_TOKENS:
        if token not in lowered:
            continue
        if token == ".env":
            # Allow explicitly referencing .env.example while catching .env or .env.local/.env.prod
            cleaned = lowered.replace(".env.example", "")
            if ".env" not in cleaned:
                continue
        return token
    key_file = SENSITIVE_FILE_RE.search(text)
    if key_file:
        return "." + key_file.group(1).lower()
    return None


def _real(path: str, cwd: str) -> str:
    if path.lower().startswith("file:"):
        path = url2pathname(urlsplit(path).path)
    elif os.name == "nt" and re.match(r"/[A-Za-z]:", path):  # agy reports finished calls as /C:/...
        path = path[1:]
    return os.path.normcase(os.path.realpath(os.path.join(cwd, os.path.expanduser(path))))


def _inside(full: str, folder: str) -> bool:
    try:
        return os.path.commonpath([full, folder]) == folder
    except ValueError:  # different drives
        return False


def is_control_file(path: str, cwd: str) -> bool:
    """True for a file under .agents/, .git/ and the like inside the workspace."""
    full, base = _real(path, cwd), _real(cwd, cwd)
    return _inside(full, base) and not CONTROL_DIRS.isdisjoint(os.path.relpath(full, base).split(os.sep))


def path_problem(path: str, workspaces: list[str], cwd: str, write: bool) -> str:
    """Why this path needs a question, or '' when it does not."""
    full = _real(path, cwd)
    hit = contains_sensitive_path(path) or contains_sensitive_path(full)
    if hit:
        return f"碰到敏感檔案或設定（{hit}）"
    if write and full == _real(__file__, cwd):
        return "會改到檔案防護本身"
    if any(_inside(full, _real(w, cwd)) for w in workspaces):
        if write and any(is_control_file(full, w) for w in workspaces):
            return "會改到 agy 或 git 的設定"
        return ""
    home = os.path.join(os.path.expanduser("~"), ".gemini")
    if any(_inside(full, _real(os.path.join(home, sub), cwd)) for sub in (_OWN_WRITE if write else _OWN_READ)):
        return ""
    return "工作目錄外的檔案"


def is_write_tool(name: str) -> bool:
    return not _READ_TOOL_RE.match(name or "")


def _paths(args: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for key, value in args.items():
        if _PATH_KEY_RE.search(str(key)):
            found += [v for v in (value if isinstance(value, list) else [value]) if isinstance(v, str) and v.strip() and not v.lower().startswith(("http://", "https://"))]
    return found


def decide(payload: dict[str, Any]) -> dict[str, str]:
    call = payload.get("toolCall") or {}
    name, args = str(call.get("name") or ""), call.get("args") or {}
    if _GATED_TOOL_RE.match(name):
        return {"decision": "allow"}
    workspaces = [w for w in payload.get("workspacePaths") or [] if isinstance(w, str) and w]
    cwd = payload.get("cwd") or (workspaces[0] if workspaces else "")
    paths = _paths(args)
    if not paths:
        if _FILE_TOOL_RE.match(name):
            return {"decision": "force_ask", "reason": "看不出要動哪個檔案"}
        return {"decision": "allow"}
    if not cwd:
        return {"decision": "force_ask", "reason": "看不出工作目錄在哪"}
    for path in paths:
        why = path_problem(path, workspaces or [cwd], cwd, is_write_tool(name))
        if why:
            return {"decision": "force_ask", "reason": why}
    return {"decision": "allow"}


def hook_main() -> int:
    try:
        answer = decide(json.loads(sys.stdin.buffer.read().decode("utf-8")))
    except BaseException as exc:
        answer = {"decision": "force_ask", "reason": f"檔案防護出錯：{type(exc).__name__}"}
    sys.stdout.write(json.dumps(answer))
    sys.stdout.flush()
    return 0


# --- install / check -----------------------------------------------------------------------------


def hooks_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".gemini", "config", "hooks.json")


def hook_command() -> str:
    parts = [sys.executable, "-I", "-S", os.path.abspath(__file__)]
    return " ".join(f'"{p}"' if re.search(r"[\s&()^;,=]", p) else p for p in parts)


def _load(path: str) -> dict[str, Any]:
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("hooks.json is not a JSON object")
    return data


def _save(path: str, data: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        with open(path, "rb") as src, open(f"{path}.bak-{time.strftime('%Y%m%d-%H%M%S')}", "wb") as dst:
            dst.write(src.read())
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def install(path: Optional[str] = None) -> None:
    path = path or hooks_path()
    data = _load(path)
    data[HOOK_NAME] = {
        "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_command(), "timeout": 20}]}]
    }
    _save(path, data)


def uninstall(path: Optional[str] = None) -> bool:
    path = path or hooks_path()
    data = _load(path)
    if data.pop(HOOK_NAME, None) is None:
        return False
    _save(path, data)
    return True


def check(path: Optional[str] = None) -> str:
    """'' when the hook is installed and answers correctly, else what is wrong."""
    try:
        entry = _load(path or hooks_path()).get(HOOK_NAME)
        if not isinstance(entry, dict):
            return "還沒安裝"
        if entry.get("enabled") is False:
            return "被停用了"
        group = entry["PreToolUse"][0]
        if group.get("matcher") != "*":
            return "設定被改過"
        command = group["hooks"][0]["command"]
        base = os.path.abspath(os.sep)
        ws = os.path.join(base, "guard-check", "ws")
        for target, expected in ((os.path.join(ws, "a.txt"), "allow"), (os.path.join(base, "guard-check", "b.txt"), "force_ask")):
            payload = {"toolCall": {"name": "read_file", "args": {"Path": target}}, "cwd": ws, "workspacePaths": [ws]}
            res = subprocess.run(
                command, shell=True, input=json.dumps(payload).encode(), capture_output=True, timeout=20,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if res.returncode != 0 or json.loads(res.stdout).get("decision") != expected:
                return "有安裝，但執行不正常"
    except Exception as exc:
        return f"檢查失敗（{type(exc).__name__}）"
    return ""


def main(argv: list[str]) -> int:
    if not argv:
        return hook_main()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if argv == ["--install"]:
        install()
    elif argv == ["--uninstall"]:
        print("已移除檔案防護。" if uninstall() else "本來就沒有安裝。")
        return 0
    elif argv != ["--check"]:
        print("用法：python file_guard.py --install | --check | --uninstall")
        return 2
    problem = check()
    print(f"❌ 檔案防護：{problem}" if problem else f"✅ 檔案防護已生效（{hooks_path()}）。已在執行的 agy 要重開才會套用。")
    return 1 if problem else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
