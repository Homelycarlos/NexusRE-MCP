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
            "paths": [], "plugin_dest": "Ghidra/Features/Python/ghidra_scripts",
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
                                if hint in low and tool in tools and os.path.isdir(loc_dir):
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
    if ghidra_scripts not in tools["Ghidra"]["paths"]:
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
    return tools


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

    return tools


def do_install_plugins(tools_found, silent=False):
    import urllib.request
    import json
    import zipfile
    import tempfile

    script_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    plugins_dir = os.path.join(script_dir, "plugins")
    installed = 0

    for tool_name, data in tools_found.items():
        if not data["src"]:
            continue

        if tool_name == "x64dbg" and data["paths"]:
            for path in data["paths"]:
                dp32_path = os.path.join(path, "x32", "plugins", "x64dbgpy.dp32")
                dp64_path = os.path.join(path, "x64", "plugins", "x64dbgpy.dp64")
                if not os.path.exists(dp32_path) and not os.path.exists(dp64_path):
                    if not silent:
                        print(f"  [*] x64dbgpy is missing in {path}. Downloading and installing...")
                    try:
                        req = urllib.request.Request("https://api.github.com/repos/x64dbg/x64dbgpy/releases/latest", headers={'User-Agent': 'Mozilla/5.0'})
                        with urllib.request.urlopen(req) as response:
                            release_info = json.loads(response.read().decode())
                            zip_url = next(asset['browser_download_url'] for asset in release_info['assets'] if 'x64dbgpy' in asset['name'] and asset['name'].endswith('.zip'))

                        with tempfile.NamedTemporaryFile(delete=False, suffix=".zip") as tmp:
                            tmp_path = tmp.name
                            req_zip = urllib.request.Request(zip_url, headers={'User-Agent': 'Mozilla/5.0'})
                            with urllib.request.urlopen(req_zip) as response_zip:
                                shutil.copyfileobj(response_zip, tmp)

                        with zipfile.ZipFile(tmp_path, 'r') as zip_ref:
                            extract_path = os.path.dirname(path) if path.endswith("x32") or path.endswith("x64") else path
                            zip_ref.extractall(extract_path)

                        os.unlink(tmp_path)
                        if not silent:
                            print(f"  [+] x64dbgpy installed successfully into {path}.")
                    except Exception as e:
                        if not silent:
                            print(f"  [-] Failed to install x64dbgpy automatically: {e}")

        for path in data["paths"]:
            dest_dir = os.path.join(path, os.path.normpath(data["plugin_dest"]))
            if not os.path.exists(dest_dir):
                try:
                    os.makedirs(dest_dir, exist_ok=True)
                except Exception:
                    continue

            for src_rel in data["src"]:
                src_full = os.path.join(plugins_dir, os.path.normpath(src_rel))
                if os.path.exists(src_full):
                    dst_full = os.path.join(dest_dir, os.path.basename(src_rel))
                    try:
                        shutil.copy2(src_full, dst_full)
                        if not silent:
                            print(f"  [+] {tool_name}: Copied plugin to {dest_dir}")
                        installed += 1

                        import psutil
                        import subprocess

                        if tool_name == "IDA Pro":
                            appdata = os.environ.get("APPDATA", "")
                            if appdata:
                                rc_path = os.path.join(appdata, "Hex-Rays", "IDA Pro", "idapythonrc.py")
                                try:
                                    os.makedirs(os.path.dirname(rc_path), exist_ok=True)
                                    hook_code = "\nimport ida_backend_plugin\n"
                                    if not os.path.exists(rc_path) or hook_code not in open(rc_path).read():
                                        with open(rc_path, "a") as f:
                                            f.write(hook_code)
                                        if not silent:
                                            print(f"  [+] Injected auto-start hook into {rc_path}")
                                except Exception:
                                    pass

                            for proc in psutil.process_iter(['name', 'exe', 'pid']):
                                if proc.info['name'] and proc.info['name'].lower() in ('ida.exe', 'ida64.exe'):
                                    exe_path = proc.info.get('exe')
                                    if exe_path and os.path.exists(exe_path):
                                        if not silent:
                                            print(f"  [*] Restarting {proc.info['name']} (PID: {proc.info['pid']}) to load bridge...")
                                        try:
                                            os.system(f"taskkill /F /PID {proc.info['pid']} >nul 2>&1")
                                            subprocess.Popen([exe_path])
                                            if not silent:
                                                print(f"  [+] {proc.info['name']} restarted successfully.")
                                        except Exception as e:
                                            if not silent:
                                                print(f"  [-] Failed to restart {proc.info['name']}: {e}")

                        if tool_name == "x64dbg":
                            try:
                                base_dir = os.path.dirname(dest_dir)
                                release_dir = os.path.dirname(base_dir)
                                ini_name = "x64dbg.ini" if "x64" in release_dir.lower() else "x32dbg.ini"
                                ini_path = os.path.join(release_dir, ini_name)

                                scripts_dir = os.path.join(release_dir, "scripts")
                                os.makedirs(scripts_dir, exist_ok=True)

                                mac_path = os.path.join(scripts_dir, "init.mac")
                                with open(mac_path, "w") as f:
                                    f.write('Python "import x64dbg_backend_plugin"\n')

                                if os.path.exists(ini_path):
                                    import configparser
                                    config = configparser.ConfigParser()
                                    config.optionxform = str
                                    config.read(ini_path)
                                    if 'Events' not in config:
                                        config['Events'] = {}
                                    config['Events']['InitScript'] = r'scripts\init.mac'
                                    with open(ini_path, 'w') as f:
                                        config.write(f, space_around_delimiters=False)
                                    if not silent:
                                        print(f"  [+] Injected zero-touch Python hook into {ini_name}")
                            except Exception as e:
                                if not silent:
                                    print(f"  [-] Failed to configure x64dbg.ini autorun: {e}")

                            for proc in psutil.process_iter(['name', 'exe', 'pid']):
                                if proc.info['name'] and proc.info['name'].lower() in ('x64dbg.exe', 'x32dbg.exe'):
                                    exe_path = proc.info.get('exe')
                                    if exe_path and os.path.exists(exe_path):
                                        if not silent:
                                            print(f"  [*] Restarting {proc.info['name']} (PID: {proc.info['pid']}) to load bridge...")
                                        try:
                                            os.system(f"taskkill /F /PID {proc.info['pid']} >nul 2>&1")
                                            subprocess.Popen([exe_path])
                                            if not silent:
                                                print(f"  [+] {proc.info['name']} restarted successfully.")
                                        except Exception as e:
                                            if not silent:
                                                print(f"  [-] Failed to restart {proc.info['name']}: {e}")

                    except Exception as e:
                        if not silent:
                            print(f"  [!] Failed to copy {src_full} to {dest_dir}: {e}")

    return installed
