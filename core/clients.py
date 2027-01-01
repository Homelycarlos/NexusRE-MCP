"""
Universal MCP-client registry and config injector.

A single data-driven table (`iter_clients`) describes every AI assistant /
MCP host NexusRE can wire itself into, the config file(s) it uses on each OS,
and the JSON schema that client expects. `inject_server` writes the NexusRE
server block into a client's config in whatever shape that client needs,
merging into existing config without clobbering other servers.

Safety rules: a config we cannot parse is never rewritten, the original is
backed up before the first change, and writes are atomic. Files containing
comments (JSONC, TOML) are edited as text between marker comments so the user's
own formatting survives. Anything else is listed in `MANUAL_CLIENTS`.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

SERVER_NAME = "nexusre-mcp"


# ── Path helpers ────────────────────────────────────────────────────────────

def _home() -> str:
    return os.path.expanduser("~")


def _appdata() -> str:
    return os.environ.get("APPDATA", "")


def _local_appdata() -> str:
    return os.environ.get("LOCALAPPDATA", "")


def _xdg_config() -> str:
    return os.environ.get("XDG_CONFIG_HOME", os.path.join(_home(), ".config"))


def _mac_app_support() -> str:
    return os.path.join(_home(), "Library", "Application Support")


def _os() -> str:
    return platform.system()  # 'Windows' | 'Darwin' | 'Linux'


def _pick(win: Optional[str] = None, mac: Optional[str] = None, lin: Optional[str] = None) -> List[str]:
    """Return the config path(s) for the current OS, dropping Nones."""
    o = _os()
    val = {"Windows": win, "Darwin": mac, "Linux": lin}.get(o)
    return [val] if val else []


def _discover_uwp_claude() -> List[str]:
    """Claude Desktop installed from the Microsoft Store lives under Packages\\Claude_*."""
    out: List[str] = []
    la = _local_appdata()
    if not la:
        return out
    pkgs = os.path.join(la, "Packages")
    if os.path.isdir(pkgs):
        try:
            for entry in os.listdir(pkgs):
                if entry.startswith("Claude_"):
                    out.append(os.path.join(pkgs, entry, "LocalCache", "Roaming", "Claude", "claude_desktop_config.json"))
        except OSError:
            pass
    return out


# ── Schema transforms ───────────────────────────────────────────────────────
# Each client stores an MCP server slightly differently. A transform takes the
# loaded config dict + the standard stdio block {command, args} and mutates the
# dict in place so the server is registered in that client's expected shape.

def _tf_nested_mcpservers(cfg: dict, block: dict) -> None:
    """Most common: { "mcpServers": { "<name>": {command, args} } }."""
    cfg.setdefault("mcpServers", {})[SERVER_NAME] = block


def _tf_vscode_servers(cfg: dict, block: dict) -> None:
    """VS Code native MCP (mcp.json): { "servers": { "<name>": {type, command, args} } }."""
    entry = {"type": "stdio", "command": block["command"], "args": block.get("args", [])}
    cfg.setdefault("servers", {})[SERVER_NAME] = entry


def _tf_vscode_settings(cfg: dict, block: dict) -> None:
    """VS Code settings.json: { "mcp": { "servers": { "<name>": {...} } } }."""
    entry = {"type": "stdio", "command": block["command"], "args": block.get("args", [])}
    cfg.setdefault("mcp", {}).setdefault("servers", {})[SERVER_NAME] = entry


def _tf_zed_context(cfg: dict, block: dict) -> None:
    """Zed: { "context_servers": { "<name>": {source, command, args, env} } }."""
    cfg.setdefault("context_servers", {})[SERVER_NAME] = {
        "source": "custom", "command": block["command"], "args": block.get("args", []), "env": {},
    }


def _tf_copilot(cfg: dict, block: dict) -> None:
    """Copilot CLI: mcpServers, but each entry needs a type and a tool allowlist."""
    cfg.setdefault("mcpServers", {})[SERVER_NAME] = {
        "type": "local", "command": block["command"], "args": block.get("args", []), "tools": ["*"],
    }


def _tf_opencode(cfg: dict, block: dict) -> None:
    """opencode: { "mcp": { "<name>": {type, command: [exe, *args], enabled} } }."""
    cfg.setdefault("mcp", {})[SERVER_NAME] = {
        "type": "local", "command": [block["command"], *block.get("args", [])], "enabled": True,
    }


TRANSFORMS: Dict[str, Callable[[dict, dict], None]] = {
    "nested": _tf_nested_mcpservers,
    "vscode_servers": _tf_vscode_servers,
    "vscode_settings": _tf_vscode_settings,
    "zed": _tf_zed_context,
    "copilot": _tf_copilot,
    "opencode": _tf_opencode,
}

# Where each schema keeps its server table, used when uninstalling.
SERVER_TABLES = {
    "nested": ("mcpServers",), "copilot": ("mcpServers",), "vscode_servers": ("servers",),
    "vscode_settings": ("mcp", "servers"), "zed": ("context_servers",), "opencode": ("mcp",),
}
CODEX_TOML = "codex_toml"   # text-edited, so it has no dict transform


# ── Client model ──────────────────────────────────────────────────────────────

@dataclass
class Client:
    name: str
    schema: str                       # key into TRANSFORMS, or CODEX_TOML
    paths: List[str] = field(default_factory=list)
    # A directory whose existence means the app is actually installed.
    # If None, presence of the config file itself is the evidence.
    detect_dirs: List[str] = field(default_factory=list)

    def is_detected(self) -> bool:
        if any(os.path.exists(p) for p in self.paths):
            return True
        return any(os.path.isdir(d) for d in self.detect_dirs if d)


def iter_clients() -> List[Client]:
    """Build the full client registry for the current machine/OS."""
    home, appdata, local, xdg, mac = _home(), _appdata(), _local_appdata(), _xdg_config(), _mac_app_support()
    clients: List[Client] = []

    def add(name, schema, win=None, mac_=None, lin=None, extra=None, detect=None):
        paths = _pick(win, mac_, lin)
        if extra:
            paths.extend(extra)
        clients.append(Client(name=name, schema=schema, paths=[p for p in paths if p],
                              detect_dirs=[d for d in (detect or []) if d]))

    # ---- Claude family ----
    add("Claude Desktop", "nested",
        win=os.path.join(appdata, "Claude", "claude_desktop_config.json") if appdata else None,
        mac_=os.path.join(mac, "Claude", "claude_desktop_config.json"),
        lin=os.path.join(xdg, "Claude", "claude_desktop_config.json"),
        extra=_discover_uwp_claude(),
        detect=[os.path.join(appdata, "Claude") if appdata else None,
                os.path.join(mac, "Claude")])
    add("Claude Code (CLI)", "nested", extra=[os.path.join(home, ".claude.json")],
        detect=[os.path.join(home, ".claude")])

    # ---- Cursor ----
    add("Cursor", "nested", extra=[os.path.join(home, ".cursor", "mcp.json")],
        detect=[os.path.join(home, ".cursor")])

    # ---- Windsurf / Codeium ----
    add("Windsurf", "nested", extra=[os.path.join(home, ".codeium", "windsurf", "mcp_config.json")],
        detect=[os.path.join(home, ".codeium")])

    # ---- VS Code (native MCP, 1.102+) and forks ----
    add("VS Code", "vscode_servers",
        win=os.path.join(appdata, "Code", "User", "mcp.json") if appdata else None,
        mac_=os.path.join(mac, "Code", "User", "mcp.json"),
        lin=os.path.join(xdg, "Code", "User", "mcp.json"),
        detect=[os.path.join(appdata, "Code") if appdata else None, os.path.join(mac, "Code")])
    add("VS Code Insiders", "vscode_servers",
        win=os.path.join(appdata, "Code - Insiders", "User", "mcp.json") if appdata else None,
        mac_=os.path.join(mac, "Code - Insiders", "User", "mcp.json"),
        lin=os.path.join(xdg, "Code - Insiders", "User", "mcp.json"),
        detect=[os.path.join(appdata, "Code - Insiders") if appdata else None])
    add("VSCodium", "vscode_servers",
        win=os.path.join(appdata, "VSCodium", "User", "mcp.json") if appdata else None,
        mac_=os.path.join(mac, "VSCodium", "User", "mcp.json"),
        lin=os.path.join(xdg, "VSCodium", "User", "mcp.json"),
        detect=[os.path.join(appdata, "VSCodium") if appdata else None])

    # ---- VS Code extension-based agents (Cline, Roo, Windsurf-in-VSC) ----
    def vsc_globalstorage(ext_id, filename="settings/cline_mcp_settings.json"):
        return _pick(
            win=os.path.join(appdata, "Code", "User", "globalStorage", ext_id, *filename.split("/")) if appdata else None,
            mac=os.path.join(mac, "Code", "User", "globalStorage", ext_id, *filename.split("/")),
            lin=os.path.join(xdg, "Code", "User", "globalStorage", ext_id, *filename.split("/")),
        )

    add("Cline (VS Code)", "nested", extra=vsc_globalstorage("saoudrizwan.claude-dev"),
        detect=vsc_globalstorage("saoudrizwan.claude-dev", ""))
    add("Roo Code (VS Code)", "nested", extra=vsc_globalstorage("rooveterinaryinc.roo-cline", "settings/mcp_settings.json"),
        detect=vsc_globalstorage("rooveterinaryinc.roo-cline", ""))
    add("Kilo Code (VS Code)", "nested", extra=vsc_globalstorage("kilocode.kilo-code", "settings/mcp_settings.json"),
        detect=vsc_globalstorage("kilocode.kilo-code", ""))

    # ---- Standalone IDEs / hosts ----
    add("Kiro IDE", "nested", extra=[os.path.join(home, ".kiro", "settings", "mcp.json")],
        detect=[os.path.join(home, ".kiro")])
    add("Trae IDE", "nested", extra=[os.path.join(home, ".trae", "mcp.json")],
        detect=[os.path.join(home, ".trae")])
    add("Zed", "zed",
        win=os.path.join(appdata, "Zed", "settings.json") if appdata else None,
        mac_=os.path.join(home, ".config", "zed", "settings.json"),
        lin=os.path.join(xdg, "zed", "settings.json"),
        detect=[os.path.join(mac, "Zed"), os.path.join(xdg, "zed")])

    # ---- CLI agents that read JSON settings ----
    add("Gemini CLI", "nested", extra=[os.path.join(home, ".gemini", "settings.json")],
        detect=[os.path.join(home, ".gemini")])
    add("Qwen Code (CLI)", "nested", extra=[os.path.join(home, ".qwen", "settings.json")],
        detect=[os.path.join(home, ".qwen")])

    # ---- LM Studio ----
    add("LM Studio", "nested", extra=[os.path.join(home, ".lmstudio", "mcp.json"),
                                      os.path.join(home, ".cache", "lm-studio", "mcpServers.json")],
        detect=[os.path.join(home, ".lmstudio"), os.path.join(home, ".cache", "lm-studio")])

    # ---- Desktop MCP chat clients that keep a JSON config ----
    add("Witsy", "nested",
        win=os.path.join(appdata, "Witsy", "settings.json") if appdata else None,
        mac_=os.path.join(mac, "Witsy", "settings.json"),
        lin=os.path.join(xdg, "Witsy", "settings.json"),
        detect=[os.path.join(appdata, "Witsy") if appdata else None,
                os.path.join(mac, "Witsy"), os.path.join(xdg, "Witsy")])

    # ---- More agents ----
    add("Codex CLI", CODEX_TOML, extra=[os.path.join(home, ".codex", "config.toml")],
        detect=[os.path.join(home, ".codex")])
    add("GitHub Copilot CLI", "copilot", extra=[os.path.join(home, ".copilot", "mcp-config.json")],
        detect=[os.path.join(home, ".copilot")])
    add("Antigravity", "nested", extra=[os.path.join(home, ".gemini", "antigravity", "mcp_config.json")],
        detect=[os.path.join(home, ".gemini", "antigravity")])
    add("opencode", "opencode", extra=[os.path.join(home, ".config", "opencode", "opencode.json")],
        detect=[os.path.join(home, ".config", "opencode")])
    add("Amazon Q Developer", "nested", extra=[os.path.join(home, ".aws", "amazonq", "mcp.json")],
        detect=[os.path.join(home, ".aws", "amazonq")])

    return clients


# ── Clients that must be configured by hand (formats unsafe to auto-edit) ─────

MANUAL_CLIENTS = [
    ("Cherry Studio",
     "Settings -> MCP Servers -> Add -> Import from JSON (paste the --config JSON)."),
    ("Continue.dev",
     "Add under `mcpServers:` in ~/.continue/config.yaml (YAML with comments — edit by hand)."),
    ("Goose (Block)",
     "Add an `extensions` entry (type: stdio) in ~/.config/goose/config.yaml."),
    ("Warp",
     "Configure via Warp's in-app MCP settings (Settings -> AI -> MCP Servers)."),
    ("JetBrains AI Assistant",
     "Configure via Settings -> Tools -> AI Assistant -> MCP (paste the --config JSON)."),
]


# ── Injection ─────────────────────────────────────────────────────────────────

BACKUP_SUFFIX = ".nexusre-bak"
_BEGIN, _END = "nexusre-mcp begin", "nexusre-mcp end"


class ConfigError(Exception):
    """The existing config can't be edited safely, so it was left untouched."""


def _read(path: str) -> str:
    if not os.path.exists(path):
        return ""
    with open(path, "r", encoding="utf-8-sig", newline="") as f:   # some editors add a BOM
        return f.read()


def _write(path: str, text: str) -> None:
    """Back up the original once, then replace the file atomically."""
    path = os.path.realpath(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path) and not os.path.exists(path + BACKUP_SUFFIX):
        shutil.copy2(path, path + BACKUP_SUFFIX)
    tmp = f"{path}.nexusre-tmp{os.getpid()}"
    try:
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


_JSONC = re.compile(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', re.S)
_TRAILING = re.compile(r'("(?:\\.|[^"\\])*")|,(?=\s*[}\]])')


def _parse_json(text: str):
    """Return (config, is_plain_json). Accepts comments and trailing commas."""
    plain = True
    if not text.strip():
        return {}, True
    try:
        data = json.loads(text)
    except ValueError:
        plain = False
        bare = _TRAILING.sub(lambda m: m.group(1) or "", _JSONC.sub(lambda m: m.group(1) or " ", text))
        try:
            data = json.loads(bare)
        except ValueError as e:
            raise ConfigError(f"existing file is not valid JSON ({e}); left untouched") from None
    if not isinstance(data, dict):
        raise ConfigError("existing file is not a JSON object; left untouched")
    return data, plain


def _strip_marked(text: str, comment: str) -> str:
    c = re.escape(comment)
    return re.sub(rf"[ \t]*{c} {_BEGIN}\r?\n.*?{c} {_END}[^\n]*(?:\n|$)", "", text, flags=re.S)


def _insert_jsonc(text: str, client: Client, block: dict) -> str:
    """Add our server to a commented JSON file without disturbing the comments."""
    text = _strip_marked(text, "//")
    cfg, _ = _parse_json(text)
    fragment: dict = {}
    TRANSFORMS[client.schema](fragment, block)
    key = next(iter(fragment))
    if key in cfg:
        raise ConfigError(f'file has comments and already defines "{key}"; add the server by hand')
    body = json.dumps({key: fragment[key]}, indent=2, ensure_ascii=False)[2:-2]
    brace = next(m.start() for m in re.finditer(r'//[^\n]*|/\*.*?\*/|\{', text, re.S) if m.group() == "{")
    out = f"{text[:brace + 1]}\n  // {_BEGIN}\n{body},\n  // {_END}\n{text[brace + 1:].lstrip(chr(13) + chr(10))}"
    if _parse_json(out)[0] != {**cfg, **fragment}:
        raise ConfigError("could not edit commented JSON safely; left untouched")
    return out


def _edit_toml(text: str, block: Optional[dict]) -> str:
    """Drop any existing nexusre-mcp table and, if `block` is given, append a new one."""
    out = _strip_marked(text, "#")
    kept, skipping = [], False
    for line in out.splitlines(keepends=True):
        header = re.match(r"\s*\[+([^\]]+)\]", line)
        if header:
            name = re.sub(r"[\"'\s]", "", header.group(1))
            table = f"mcp_servers.{SERVER_NAME}"
            skipping = name == table or name.startswith(table + ".")
        if not skipping:
            kept.append(line)
    out = "".join(kept)
    if block:
        if out and not out.endswith("\n"):
            out += "\n"
        # JSON string/array syntax is valid TOML for these values.
        out += (f"# {_BEGIN}\n[mcp_servers.{SERVER_NAME}]\ncommand = {json.dumps(block['command'], ensure_ascii=False)}\n"
                f"args = {json.dumps(block.get('args', []), ensure_ascii=False)}\n# {_END}\n")
    try:
        import tomllib
    except ImportError:            # Python 3.10
        return out
    try:
        before, after = tomllib.loads(text), tomllib.loads(out)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"config is not editable TOML ({e}); left untouched") from None
    for doc in (before, after):    # everything except our own entry must be unchanged
        doc.get("mcp_servers", {}).pop(SERVER_NAME, None)
        if not doc.get("mcp_servers", True):
            del doc["mcp_servers"]
    if before != after:
        raise ConfigError("could not edit TOML safely; left untouched")
    return out


def _with_server(client: Client, text: str, block: dict) -> str:
    if client.schema == CODEX_TOML:
        return _edit_toml(text, block)
    cfg, plain = _parse_json(text)
    before = json.dumps(cfg, sort_keys=True)
    try:
        TRANSFORMS[client.schema](cfg, block)
    except (TypeError, AttributeError):
        raise ConfigError("existing server list has an unexpected shape; left untouched") from None
    if json.dumps(cfg, sort_keys=True) == before:
        return text
    return json.dumps(cfg, indent=2, ensure_ascii=False) if plain else _insert_jsonc(text, client, block)


def _without_server(client: Client, text: str) -> str:
    if client.schema == CODEX_TOML:
        return _edit_toml(text, None)
    stripped = _strip_marked(text, "//")
    cfg, plain = _parse_json(stripped)
    table = cfg
    for key in SERVER_TABLES[client.schema]:
        table = table.get(key) if isinstance(table, dict) else None
    if not isinstance(table, dict) or SERVER_NAME not in table:
        return stripped
    if not plain:
        raise ConfigError("file has comments; remove the nexusre-mcp entry by hand")
    del table[SERVER_NAME]
    return json.dumps(cfg, indent=2, ensure_ascii=False)


def inject_server(client: Client, server_block: dict, only_if_detected: bool = True) -> List[dict]:
    """
    Write the NexusRE server block into every config path for `client`.

    Returns a list of result dicts: {path, status} where status is one of
    'installed', 'already', 'skipped-not-detected', 'error:<msg>'.
    """
    results: List[dict] = []
    detected = client.is_detected()
    for path in client.paths:
        if only_if_detected and not detected:
            results.append({"path": path, "status": "skipped-not-detected"})
            continue
        try:
            old = _read(path)
            new = _with_server(client, old, server_block)
            if new != old:
                _write(path, new)
            status = "installed" if new != old else "already"
        except (ConfigError, OSError, UnicodeDecodeError) as e:
            status = f"error:{e}"
        results.append({"path": path, "status": status})
    return results


def remove_server(client: Client) -> List[dict]:
    """Remove only our entry from `client`. Status is 'removed', 'absent' or 'error:<msg>'."""
    results: List[dict] = []
    for path in client.paths:
        try:
            old = _read(path)
            new = _without_server(client, old) if SERVER_NAME in old else old
            if new != old:
                _write(path, new)
            status = "removed" if new != old else "absent"
        except (ConfigError, OSError, UnicodeDecodeError) as e:
            status = f"error:{e}"
        results.append({"path": path, "status": status})
    return results
