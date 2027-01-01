"""
Universal MCP-client registry and config injector.

A single data-driven table (`iter_clients`) describes every AI assistant /
MCP host NexusRE can wire itself into, the config file(s) it uses on each OS,
and the JSON schema that client expects. `inject_server` writes the NexusRE
server block into a client's config in whatever shape that client needs,
merging into existing config without clobbering other servers.

Clients whose config format can't be safely machine-edited (TOML/YAML with
user comments) are listed in `MANUAL_CLIENTS` with exact, copy-pasteable
instructions instead of being silently corrupted.
"""

from __future__ import annotations

import json
import os
import platform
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
    """Zed: { "context_servers": { "<name>": {command:{path,args}, settings:{}} } }."""
    cfg.setdefault("context_servers", {})[SERVER_NAME] = {
        "source": "custom",
        "command": {"path": block["command"], "args": block.get("args", [])},
        "settings": {},
    }


TRANSFORMS: Dict[str, Callable[[dict, dict], None]] = {
    "nested": _tf_nested_mcpservers,
    "vscode_servers": _tf_vscode_servers,
    "vscode_settings": _tf_vscode_settings,
    "zed": _tf_zed_context,
}


# ── Client model ──────────────────────────────────────────────────────────────

@dataclass
class Client:
    name: str
    schema: str                       # key into TRANSFORMS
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
            win=os.path.join(appdata, "Code", "User", "globalStorage", ext_id, filename) if appdata else None,
            mac=os.path.join(mac, "Code", "User", "globalStorage", ext_id, filename),
            lin=os.path.join(xdg, "Code", "User", "globalStorage", ext_id, filename),
        )

    add("Cline (VS Code)", "nested", extra=vsc_globalstorage("saoudrizwan.claude-dev"))
    add("Roo Code (VS Code)", "nested", extra=vsc_globalstorage("rooveterinaryinc.roo-cline"))
    add("Kilo Code (VS Code)", "nested", extra=vsc_globalstorage("kilocode.kilo-code"))

    # ---- Standalone IDEs / hosts ----
    add("Kiro IDE", "nested", extra=[os.path.join(home, ".kiro", "settings", "mcp.json")],
        detect=[os.path.join(home, ".kiro")])
    add("Trae IDE", "nested", extra=[os.path.join(home, ".trae", "mcp.json")],
        detect=[os.path.join(home, ".trae")])
    add("Zed", "zed",
        win=os.path.join(appdata, "Zed", "settings.json") if appdata else None,
        mac_=os.path.join(mac, "Zed", "settings.json"),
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
    add("Cherry Studio", "nested",
        win=os.path.join(appdata, "CherryStudio", "mcp.json") if appdata else None,
        mac_=os.path.join(mac, "CherryStudio", "mcp.json"),
        lin=os.path.join(xdg, "CherryStudio", "mcp.json"),
        detect=[os.path.join(appdata, "CherryStudio") if appdata else None,
                os.path.join(mac, "CherryStudio"), os.path.join(xdg, "CherryStudio")])

    return clients


# ── Clients that must be configured by hand (formats unsafe to auto-edit) ─────

MANUAL_CLIENTS = [
    ("Codex CLI (OpenAI)",
     "Add to ~/.codex/config.toml:\n"
     "    [mcp_servers.nexusre-mcp]\n"
     "    command = \"<python>\"\n"
     "    args = [\"<path-to>/main.py\"]"),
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

def _load(path: str) -> dict:
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, dict) else {}
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def inject_server(client: Client, server_block: dict, only_if_detected: bool = True) -> List[dict]:
    """
    Write the NexusRE server block into every config path for `client`.

    Returns a list of result dicts: {path, status} where status is one of
    'installed', 'already', 'skipped-not-detected', 'error:<msg>'.
    """
    results: List[dict] = []
    transform = TRANSFORMS[client.schema]
    detected = client.is_detected()

    for path in client.paths:
        if only_if_detected and not detected and not os.path.exists(path):
            results.append({"path": path, "status": "skipped-not-detected"})
            continue

        cfg = _load(path)
        before = json.dumps(cfg, sort_keys=True)
        transform(cfg, server_block)
        after = json.dumps(cfg, sort_keys=True)

        try:
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2)
            results.append({"path": path, "status": "already" if before == after else "installed"})
        except OSError as e:
            results.append({"path": path, "status": f"error:{e}"})

    return results
