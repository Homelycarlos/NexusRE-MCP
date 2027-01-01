"""
RE-tool detection and backend-plugin installer.

Detection runs in two tiers:
  1. fast_scan  — Windows registry (uninstall keys + App Paths), PATH, and a
     curated list of well-known install directories. Sub-second, no crawl.
  2. deep_scan  — fast_scan first, then an optional bounded multi-drive walk
     for tools installed in unusual locations.

Both return the same `tools` dict so `do_install_plugins` works with either.
"""

import os
import sys
import string
import ctypes
import re
import shutil


def _tool_registry() -> dict:
    """The canonical table of RE tools, their executable markers, where each
    backend plugin must be copied, and which plugin file(s) to copy."""
    return {
        "IDA Pro": {
            "markers": ["ida.exe", "ida64.exe", "ida", "ida64"],
            "paths": [], "plugin_dest": "plugins",
            "src": ["ida/ida_backend_plugin.py"],
        },
        "Ghidra": {
            "markers": ["ghidrarun.bat", "ghidrarun"],
            "paths": [], "plugin_dest": "",
            "src": ["ghidra/ghidra_backend_plugin.py", "ghidra/ghidra_backend_plugin.java"],
        },
        "x64dbg": {
            "markers": ["x64dbg.exe", "x32dbg.exe"],
            "paths": [], "plugin_dest": "plugins/x64dbgpy/x64dbgpy/autorun",
            "src": ["x64dbg/x64dbg_backend_plugin.py"],
        },
        "Binary Ninja": {
            "markers": ["binaryninja.exe", "binaryninja"],
            "paths": [], "plugin_dest": "plugins",
            "src": ["binja/binja_backend_plugin.py"],
        },
        "Cheat Engine": {
            "markers": ["cheat engine.exe", "cheatengine-x86_64.exe", "cheatengine-i386.exe"],
            "paths": [], "plugin_dest": "autorun",
            "src": ["ce/ce_backend_plugin.lua"],
        },
        "dnSpy": {
            "markers": ["dnspy.exe", "dnspy-x86.exe"],
            "paths": [], "plugin_dest": ".",
            "src": ["exdnspy/bin/Release/net9.0/NexusRE.Exdnspy.dll"],
        },
        # Headless / CLI tools — detected for reporting; adapters need no plugin copy.
        "radare2": {"markers": ["radare2.exe", "r2.exe", "radare2", "r2"], "paths": [], "plugin_dest": "", "src": []},
        "Cutter": {"markers": ["cutter.exe", "cutter"], "paths": [], "plugin_dest": "", "src": []},
    }


# ── Fast detection: well-known directories ────────────────────────────────────

def _known_dirs() -> list:
    """Common parent directories where RE tools get installed."""
    dirs = []
    if sys.platform == "win32":
        for env in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "LOCALAPPDATA"):
            p = os.environ.get(env)
            if p:
                dirs.append(p)
        home = os.path.expanduser("~")
        dirs += [os.path.join(home, "Desktop"), os.path.join(home, "Downloads"),
                 "C:\\", "C:\\Tools", "C:\\RE", "D:\\", "D:\\Tools"]
    elif sys.platform == "darwin":
        dirs += ["/Applications", os.path.expanduser("~/Applications")]
    else:
        dirs += ["/usr/bin", "/usr/local/bin", "/opt", os.path.expanduser("~/.local/bin")]
    return [d for d in dirs if d and os.path.isdir(d)]


def _scan_dir_shallow(base: str, tools: dict, max_depth: int = 3):
    """Walk `base` to a shallow depth, matching executable markers."""
    base = os.path.abspath(base)
    for root, subdirs, files in os.walk(base):
        depth = root[len(base):].count(os.sep)
        if depth >= max_depth:
            subdirs[:] = []
            continue
        subdirs[:] = [d for d in subdirs if not d.startswith(".") and d.lower() not in
                      {"windows", "system32", "winsxs", "$recycle.bin", "node_modules"}]
        lower = {f.lower() for f in files}
        for name, data in tools.items():
            if any(m in lower for m in data["markers"]):
                if root not in data["paths"]:
                    data["paths"].append(root)


def _windows_registry_dirs(tools: dict):
    """Read install locations from the Windows uninstall registry + App Paths."""
    if sys.platform != "win32":
        return
    try:
        import winreg
    except ImportError:
        return

    hives = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    name_hints = {
        "ida": "IDA Pro", "ghidra": "Ghidra", "x64dbg": "x64dbg",
        "binary ninja": "Binary Ninja", "binaryninja": "Binary Ninja",
        "cheat engine": "Cheat Engine", "dnspy": "dnSpy", "cutter": "Cutter", "radare2": "radare2",
    }
    for hive, subkey in hives:
        try:
            with winreg.OpenKey(hive, subkey) as root:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(root, i)
                        i += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(root, sub) as k:
                            try:
                                disp = winreg.QueryValueEx(k, "DisplayName")[0]
                            except OSError:
                                continue
                            loc = ""
                            for val in ("InstallLocation", "DisplayIcon"):
                                try:
                                    loc = winreg.QueryValueEx(k, val)[0]
                                    break
                                except OSError:
                                    continue
                            if not loc:
                                continue
                            loc_dir = loc if os.path.isdir(loc) else os.path.dirname(loc.strip('"').split(",")[0])
                            low = disp.lower()
                            for hint, tool in name_hints.items():
                                if re.search(rf"\b{hint}\b", low) and tool in tools and os.path.isdir(loc_dir):
                                    if loc_dir not in tools[tool]["paths"]:
                                        tools[tool]["paths"].append(loc_dir)
                    except OSError:
                        continue
        except OSError:
            continue


def _path_env_dirs(tools: dict):
    """Detect CLI tools (radare2, Cutter) that live on PATH."""
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if not d or not os.path.isdir(d):
            continue
        try:
            lower = {f.lower() for f in os.listdir(d)}
        except OSError:
            continue
        for name, data in tools.items():
            if any(m in lower for m in data["markers"]) and d not in data["paths"]:
                data["paths"].append(d)


def _appdata_defaults(tools: dict):
    """Pre-seed user-profile plugin dirs that always apply."""
    appdata = os.environ.get("APPDATA", "")
    if appdata:
        ida_appdata = os.path.join(appdata, "Hex-Rays", "IDA Pro")
        if os.path.exists(ida_appdata) and ida_appdata not in tools["IDA Pro"]["paths"]:
            tools["IDA Pro"]["paths"].append(ida_appdata)
        binja_appdata = os.path.join(appdata, "Binary Ninja")
        if os.path.exists(binja_appdata) and binja_appdata not in tools["Binary Ninja"]["paths"]:
            tools["Binary Ninja"]["paths"].append(binja_appdata)
    ghidra_scripts = os.path.join(os.path.expanduser("~"), "ghidra_scripts")
    if os.path.isdir(ghidra_scripts):
        tools["Ghidra"]["paths"].append(ghidra_scripts)


def fast_scan_for_re_tools() -> dict:
    """Sub-second detection via registry, PATH, and well-known dirs. No full crawl."""
    tools = _tool_registry()
    _appdata_defaults(tools)
    _windows_registry_dirs(tools)
    _path_env_dirs(tools)
    for base in _known_dirs():
        try:
            _scan_dir_shallow(base, tools)
        except Exception:
            continue
    _dedupe(tools)
    return tools


def _dedupe(tools: dict):
    for data in tools.values():
        unique = {}
        for p in data["paths"]:
            unique.setdefault(os.path.normcase(os.path.normpath(p)), os.path.normpath(p))
        data["paths"] = list(unique.values())


# ── Deep detection: bounded multi-drive walk ──────────────────────────────────

def deep_scan_for_re_tools(include_drive_walk: bool = True) -> dict:
    """Fast scan first; then optionally crawl all drives for unusual installs."""
    tools = fast_scan_for_re_tools()

    found_any = any(d["paths"] for d in tools.values())
    if not include_drive_walk:
        return tools

    drives = []
    if sys.platform == "win32":
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        for letter in string.ascii_uppercase:
            if bitmask & 1:
                drives.append(f"{letter}:\\")
            bitmask >>= 1
    else:
        drives = ["/"]

    skip_dirs = {"Windows", "System32", "WinSxS", "$Recycle.Bin", "System Volume Information",
                 ".git", "node_modules", "ProgramData", "AppData", "Local", "LocalLow", "Roaming",
                 ".venv", "venv", "env", "site-packages", "Cache"}

    import concurrent.futures
    import threading
    lock = threading.Lock()

    def scan_drive(drive):
        try:
            for root, dirs, files in os.walk(drive):
                depth = root[len(drive):].count(os.sep)
                if depth > 5:
                    dirs[:] = []
                    continue
                dirs[:] = [d for d in dirs if d not in skip_dirs and not d.startswith(".")]
                lower = {f.lower() for f in files}
                for name, data in tools.items():
                    if any(m in lower for m in data["markers"]):
                        with lock:
                            if root not in data["paths"]:
                                data["paths"].append(root)
                                print(f"  [+] Found {name} at: {root}")
        except Exception:
            pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(drives))) as executor:
        executor.map(scan_drive, drives)

    _dedupe(tools)
    return tools


IDA_HOOK = "import ida_backend_plugin"
X64DBG_HOOK = 'Python "import x64dbg_backend_plugin"'


def _plugins_dir() -> str:
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "plugins")


def _plugin_dirs(tool_name: str, data: dict) -> list:
    """Where a tool's plugin belongs. IDA and Ghidra load from the user profile,
    which needs no admin rights and covers every installed version."""
    if not data["paths"]:
        return []
    if tool_name == "IDA Pro" and os.environ.get("APPDATA"):
        return [os.path.join(os.environ["APPDATA"], "Hex-Rays", "IDA Pro", "plugins")]
    if tool_name == "Ghidra":
        return [os.path.join(os.path.expanduser("~"), "ghidra_scripts")]
    return [os.path.join(p, os.path.normpath(data["plugin_dest"])) for p in data["paths"]]


def _ida_rc() -> str:
    return os.path.join(os.environ.get("APPDATA", ""), "Hex-Rays", "IDA Pro", "idapythonrc.py")


def _add_line(path: str, line: str):
    """Append `line` to a startup script unless it is already there."""
    text = ""
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            text = f.read()
    if line in text.splitlines():
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(("\n" if text and not text.endswith("\n") else "") + line + "\n")


def _remove_line(path: str, line: str):
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as f:
        lines = f.readlines()
    kept = [x for x in lines if x.strip() != line]
    if kept != lines:
        with open(path, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
            f.writelines(kept)


def _install_x64dbgpy(path: str):
    """x64dbg has no built-in Python; fetch the official x64dbgpy plugin if missing."""
    release = os.path.dirname(path) if os.path.basename(path).lower() in ("x32", "x64") else path
    if any(os.path.exists(os.path.join(release, arch, "plugins", f"x64dbgpy.{ext}"))
           for arch, ext in (("x32", "dp32"), ("x64", "dp64"))):
        return
    import io
    import json
    import urllib.request
    import zipfile

    def get(url):
        req = urllib.request.Request(url, headers={"User-Agent": "NexusRE-MCP-Installer"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read()

    info = json.loads(get("https://api.github.com/repos/x64dbg/x64dbgpy/releases/latest"))
    url = next(a["browser_download_url"] for a in info["assets"]
               if "x64dbgpy" in a["name"] and a["name"].endswith(".zip"))
    zipfile.ZipFile(io.BytesIO(get(url))).extractall(release)


def _hook_x64dbg(path: str):
    import configparser
    mac = os.path.join(path, "scripts", "init.mac")
    _add_line(mac, X64DBG_HOOK)
    for exe in ("x64dbg", "x32dbg"):
        ini = os.path.join(path, exe + ".ini")
        if not os.path.exists(ini):
            continue
        config = configparser.ConfigParser(interpolation=None, strict=False)
        config.optionxform = str
        config.read(ini, encoding="utf-8-sig")
        if not config.has_section("Events"):
            config.add_section("Events")
        if config["Events"].get("InitScript"):   # never replace the user's own script
            continue
        config["Events"]["InitScript"] = r"scripts\init.mac"
        with open(ini, "w", encoding="utf-8") as f:
            config.write(f, space_around_delimiters=False)


def do_install_plugins(tools_found, silent=False, errors=None):
    """Copy backend plugins into every detected tool. Returns the number of files
    copied; failures are appended to `errors`. Running tools are never restarted,
    because that would discard unsaved work."""
    errors = [] if errors is None else errors
    say = (lambda *_: None) if silent else print
    installed = 0

    for tool_name, data in tools_found.items():
        if not data["src"] or not data["paths"]:
            continue
        sources = [os.path.join(_plugins_dir(), os.path.normpath(s)) for s in data["src"]]
        sources = [s for s in sources if os.path.exists(s)]
        if not sources:
            say(f"  [!] {tool_name}: found, but its plugin must be compiled first (see plugins/)")
            continue

        if tool_name == "x64dbg":
            for path in data["paths"]:
                try:
                    _install_x64dbgpy(path)
                except Exception as e:
                    errors.append(f"x64dbg: could not install x64dbgpy: {e}")
                    say(f"  [-] {errors[-1]}")

        for dest_dir in _plugin_dirs(tool_name, data):
            try:
                os.makedirs(dest_dir, exist_ok=True)
                for src in sources:
                    shutil.copy2(src, os.path.join(dest_dir, os.path.basename(src)))
                    installed += 1
                say(f"  [+] {tool_name}: plugin installed in {dest_dir}")
            except OSError as e:
                hint = " (run the installer as administrator)" if isinstance(e, PermissionError) else ""
                errors.append(f"{tool_name}: {e}{hint}")
                say(f"  [-] {errors[-1]}")

        try:
            if tool_name == "IDA Pro" and os.environ.get("APPDATA"):
                _add_line(_ida_rc(), IDA_HOOK)
            elif tool_name == "x64dbg":
                for path in data["paths"]:
                    _hook_x64dbg(path)
        except Exception as e:
            errors.append(f"{tool_name}: auto-start hook failed: {e}")
            say(f"  [-] {errors[-1]}")

    return installed


def do_remove_plugins(tools_found, errors=None) -> int:
    """Delete the plugin files and startup hooks written by do_install_plugins."""
    errors = [] if errors is None else errors
    removed = 0
    for tool_name, data in tools_found.items():
        for dest_dir in _plugin_dirs(tool_name, data):
            for src in data["src"]:
                target = os.path.join(dest_dir, os.path.basename(src))
                try:
                    if os.path.isfile(target):
                        os.remove(target)
                        removed += 1
                        print(f"  [+] {tool_name}: removed {target}")
                except OSError as e:
                    errors.append(f"{tool_name}: {e}")
                    print(f"  [-] {errors[-1]}")
        try:
            if tool_name == "IDA Pro":
                _remove_line(_ida_rc(), IDA_HOOK)
            elif tool_name == "x64dbg":
                for path in data["paths"]:
                    _remove_line(os.path.join(path, "scripts", "init.mac"), X64DBG_HOOK)
        except OSError as e:
            errors.append(f"{tool_name}: {e}")
    return removed
