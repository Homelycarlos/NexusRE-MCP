import os
import sys
import json
import logging
import platform
import threading

# Ensure the root directory is accessible so modules resolve correctly
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.server import mcp
from core.setup_scanner import deep_scan_for_re_tools, fast_scan_for_re_tools, do_install_plugins

logger = logging.getLogger("NexusRE")

# Global flag set by background updater
_update_available = False


def get_config_json() -> dict:
    """Generate the MCP client configuration JSON dynamically."""
    script_path = os.path.abspath(__file__)
    root_dir = os.path.dirname(script_path)
    venv_python = os.path.join(root_dir, ".venv", "Scripts", "python.exe") if platform.system() == "Windows" else os.path.join(root_dir, ".venv", "bin", "python")
    
    # If the user has already run 'uv sync', use the venv for zero-latency startup
    if os.path.exists(venv_python):
        return {
            "mcpServers": {
                "nexusre-mcp": {
                    "command": venv_python,
                    "args": [script_path]
                }
            }
        }
    
    # Fallback to uv run --with if no venv is found
    return {
        "mcpServers": {
            "nexusre-mcp": {
                "command": "uv",
                "args": [
                    "run",
                    "--with", "mcp[cli]",
                    "--with", "pydantic",
                    "--with", "aiohttp",
                    "--with", "frida",
                    "--with", "r2pipe",
                    "--with", "pymem",
                    "--with", "aiosqlite",
                    script_path
                ]
            }
        }
    }


def print_config():
    """Print the JSON configuration for manual copy-paste."""
    config = get_config_json()
    print("=========================================")
    print(" NEXUSRE-MCP SERVER CONFIGURATION")
    print("=========================================\n")
    print("Copy the JSON block below and paste it into your MCP client's configuration file.")
    print("(Or just run 'nexusre-mcp --install' to auto-configure every client on this machine.)\n")
    print(" - Claude Desktop: %APPDATA%\\Claude\\claude_desktop_config.json or ~/Library/Application Support/Claude/claude_desktop_config.json")
    print(" - Claude Code: ~/.claude.json")
    print(" - Cursor: ~/.cursor/mcp.json")
    print(" - Windsurf: ~/.codeium/windsurf/mcp_config.json")
    print(" - Gemini CLI: ~/.gemini/settings.json  |  Qwen Code: ~/.qwen/settings.json")
    print(" - VS Code (native): %APPDATA%\\Code\\User\\mcp.json (uses a 'servers' key)")
    print(" - Cline/Roo/Kilo (VS Code): extension globalStorage cline_mcp_settings.json")
    print(" - Kiro: ~/.kiro/settings/mcp.json  |  Trae: ~/.trae/mcp.json  |  Zed: settings.json ('context_servers')\n")
    print(json.dumps(config, indent=2))
    print("\n=========================================")
    sys.exit(0)


def auto_install():
    install_report = _do_client_injection(verbose=True, only_if_detected=False)
    sys.exit(0)


def _do_client_injection(verbose: bool, only_if_detected: bool) -> dict:
    """Inject the NexusRE server block into every known MCP client.

    only_if_detected=True  -> only touch clients that appear to be installed.
    only_if_detected=False -> write config for every client (full coverage).
    """
    from core.clients import iter_clients, inject_server, MANUAL_CLIENTS, SERVER_NAME

    server_block = get_config_json()["mcpServers"][SERVER_NAME]

    if verbose:
        print("\n============================================")
        print("|     MCP UNIVERSAL AUTO-INSTALLER         |")
        print("============================================\n")

    installed = already = skipped = 0
    touched_clients = 0

    for client in iter_clients():
        results = inject_server(client, server_block, only_if_detected=only_if_detected)
        if not results:
            continue
        client_touched = False
        for r in results:
            status = r["status"]
            if status == "installed":
                installed += 1
                client_touched = True
                if verbose:
                    print(f"[+] {client.name}\n    Installed -> {r['path']}")
            elif status == "already":
                already += 1
                client_touched = True
                if verbose:
                    print(f"[OK] {client.name}\n    Already configured -> {r['path']}")
            elif status == "skipped-not-detected":
                skipped += 1
            elif status.startswith("error:"):
                if verbose:
                    print(f"[-] {client.name}\n    {status}")
        if client_touched:
            touched_clients += 1

    if verbose:
        print(f"\n[*] {installed} new, {already} already configured across {touched_clients} client(s).")
        if skipped:
            print(f"[*] Skipped {skipped} path(s) for clients not detected on this machine.")
        print("\n--- Manual configuration (formats we won't auto-edit) ---")
        for name, instr in MANUAL_CLIENTS:
            print(f"- {name}: {instr}")
        print("\n============================================")

    return {"installed": installed, "already": already, "skipped": skipped, "clients": touched_clients}

def install_plugins():
    """Auto-detect installed RE tools and copy the corresponding backend plugins."""
    deep = "--deep" in sys.argv
    if deep:
        print("[*] Deep-scanning all drives for RE tools. This may take a few minutes...")
        tools_found = deep_scan_for_re_tools()
    else:
        print("[*] Fast-scanning for RE tools (registry + known paths)...")
        tools_found = fast_scan_for_re_tools()
        if not any(d["paths"] for d in tools_found.values()):
            print("[*] Nothing found in known locations — falling back to a full drive scan...")
            tools_found = deep_scan_for_re_tools()
    installed = do_install_plugins(tools_found)
    print(f"\n[*] Installed {installed} plugin(s). Restart your RE tools for changes to take effect.")
    sys.exit(0)

def setup_wizard():
    """One-command setup: detect tools, install plugins, inject MCP config."""
    print("")
    print("============================================")
    print("|     NEXUSRE-MCP SETUP WIZARD             |")
    print("============================================")
    print("")

    print("[1/4] Detecting reverse engineering tools (registry + known paths)...")
    tools_found = fast_scan_for_re_tools()
    count = sum(1 for data in tools_found.values() if data["paths"])
    if count == 0:
        print("      Nothing in known locations — running a full drive scan (slower)...")
        tools_found = deep_scan_for_re_tools()
        count = sum(1 for data in tools_found.values() if data["paths"])

    print(f"\n  Found {count} tool type(s).\n")
    for name, data in tools_found.items():
        if data["paths"]:
            print(f"  [+] {name}: {data['paths'][0]}")
        else:
            print(f"  [-] {name}: not found")

    print("\n[2/4] Installing backend plugins...")
    installed = do_install_plugins(tools_found, silent=False)
    print(f"  Installed {installed} plugin(s).")

    print("\n[3/4] Configuring MCP clients...")
    auto_install_silent()

    print("\n[4/4] Probing for running backends...")
    from core.auto_session import detect_running_backends
    backends = detect_running_backends()
    if backends:
        for b in backends:
            print(f"  [+] {b['backend']} detected on port {b['port']}")
    else:
        print("  [-] No backends running. Start IDA/Ghidra and they'll auto-connect.")

    print("")
    print("============================================")
    print("|  [+] SETUP COMPLETE!                     |")
    print("--------------------------------------------")
    print("|  Restart Claude/Cursor to activate.      |")
    print("|  Then ask: 'Run full_analysis'            |")
    print("============================================")
    print("")
    sys.exit(0)

def install_plugins_silent():
    """Install plugins without sys.exit."""
    tools_found = deep_scan_for_re_tools()
    do_install_plugins(tools_found, silent=True)


def auto_install_silent():
    """Configure only the MCP clients that are actually installed (setup wizard)."""
    report = _do_client_injection(verbose=False, only_if_detected=True)
    total = report["installed"] + report["already"]
    if total:
        print(f"  [+] Configured {report['clients']} detected MCP client(s) "
              f"({report['installed']} new, {report['already']} already set).")
    else:
        print("  [-] No installed MCP clients detected. Run 'nexusre-mcp --install' to configure all known clients anyway.")


def doctor():
    """Diagnose the install: clients configured, RE tools detected, backends live, deps."""
    print("\n============================================")
    print("|     NEXUSRE-MCP DOCTOR                    |")
    print("============================================\n")

    print("[MCP CLIENTS]")
    from core.clients import iter_clients, SERVER_NAME
    for client in iter_clients():
        detected = client.is_detected()
        configured = False
        for p in client.paths:
            if os.path.exists(p):
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        if SERVER_NAME in f.read():
                            configured = True
                            break
                except OSError:
                    pass
        mark = "[OK]" if configured else ("[..]" if detected else "[--]")
        state = "configured" if configured else ("detected, not configured" if detected else "not detected")
        print(f"  {mark} {client.name}: {state}")

    print("\n[RE TOOLS]")
    tools = fast_scan_for_re_tools()
    for name, data in tools.items():
        if data["paths"]:
            print(f"  [OK] {name}: {data['paths'][0]}")
        else:
            print(f"  [--] {name}: not found")

    print("\n[LIVE BACKENDS]")
    try:
        from core.auto_session import detect_running_backends
        backends = detect_running_backends()
        if backends:
            for b in backends:
                print(f"  [OK] {b['backend']} on port {b['port']}")
        else:
            print("  [--] none running")
    except Exception as e:
        print(f"  [--] probe failed: {e}")

    print("\n[OPTIONAL DEPENDENCIES]")
    for mod in ["frida", "capstone", "keystone", "unicorn", "pymem", "yara", "r2pipe", "angr", "github", "psutil"]:
        try:
            __import__(mod)
            print(f"  [OK] {mod}")
        except ImportError:
            print(f"  [--] {mod} (install with: pip install nexusre-mcp[all])")

    print("\n============================================")
    sys.exit(0)


def quickstart():
    """Interactive quickstart guide."""
    print("""
======================================================
|          NEXUSRE-MCP QUICKSTART GUIDE              |
======================================================

  Your first 5 minutes with NexusRE-MCP:

  -- STEP 1: CONNECT ---------------------------------
  | Open your target binary in IDA Pro or Ghidra.     |
  | The backend plugin starts automatically on the    |
  | default port (IDA:10101, Ghidra:10102).           |
  ----------------------------------------------------

  -- STEP 2: DETECT ----------------------------------
  | Ask the AI:                                       |
  |   "Detect my backends"                            |
  |                                                   |
  | NexusRE auto-probes all ports and creates         |
  | sessions. Zero configuration needed.              |
  ----------------------------------------------------

  -- STEP 3: ANALYZE ---------------------------------
  | Ask the AI:                                       |
  |   "Run full_analysis on the loaded binary"        |
  |                                                   |
  | This decompiles 200 functions, auto-annotates     |
  | crypto/networking/anti-cheat patterns, and runs   |
  | a vulnerability scan. One command.                |
  ----------------------------------------------------

  -- STEP 4: HUNT ------------------------------------
  | "Find functions similar to this decryption"       |
  | "Suggest names for the function at 0x140001234"   |
  | "Generate a YARA rule for this function"          |
  | "Show me the vulnerability report"                |
  ----------------------------------------------------

  -- STEP 5: EXPORT ----------------------------------
  | "Export all symbols as an IDA script"             |
  | "Sync symbols from IDA to Ghidra"                 |
  | "Generate a Frida hook for this function"         |
  ----------------------------------------------------


  💡 Pro tip: Every rename you do teaches the AI.
     The more you use it, the smarter it gets.
""")
    sys.exit(0)




def print_help():
    print("""
NexusRE-MCP Server v4.1
=======================================

Usage:
  nexusre-mcp                       Start the MCP server (stdio transport)
  nexusre-mcp setup                 One-command setup wizard (detect + plugins + config)
  nexusre-mcp doctor                Diagnose clients, tools, backends, and dependencies
  nexusre-mcp quickstart            Interactive quickstart guide
  nexusre-mcp --config              Print JSON config for manual setup
  nexusre-mcp --install             Inject config into EVERY known MCP client (full coverage)
  nexusre-mcp --install-plugins     Fast-detect RE tools and copy backend plugins
  nexusre-mcp --install-plugins --deep   Full multi-drive scan for RE tools
  nexusre-mcp --transport sse       Start with SSE transport (HTTP)
  nexusre-mcp --port 8080           Set the SSE server port
  nexusre-mcp --help                Show this help message

Auto-configures: Claude Desktop/Code, Cursor, Windsurf, VS Code (+Insiders/VSCodium),
  Cline/Roo/Kilo, Gemini CLI, Qwen Code, Kiro, Trae, Zed, LM Studio, Witsy, Cherry Studio.

Supported Backends:
  - ida          (Port 10101)    - ghidra       (Port 10102)
  - x64dbg       (Port 10103)    - binja        (Port 10104)
  - cheatengine  (Port 10105)    - exdnspy      (Port 10106)
  - radare2      (Headless)      - frida        (Headless)
  - kernel       (Headless)
""")
    sys.exit(0)


def auto_update_silent():
    """Silently check for and apply updates once every 24 hours.

    Runs in a background daemon thread so it never blocks MCP stdio startup.
    If an update is applied, sets ``_update_available`` and logs a message
    instead of calling ``os.execl`` (which would kill the stdio transport).
    ZIP-path updates use an atomic download-verify-backup-swap strategy.
    """
    global _update_available
    try:
        import subprocess, time, shutil, tempfile, urllib.request, zipfile
        root_dir = os.path.dirname(os.path.abspath(__file__))
        last_update_file = os.path.join(root_dir, ".last_update")

        now = time.time()
        if os.path.exists(last_update_file):
            with open(last_update_file, "r") as f:
                try:
                    if now - float(f.read().strip()) < 86400:
                        return
                except ValueError:
                    pass

        git_dir = os.path.join(root_dir, ".git")
        did_update = False

        if os.path.exists(git_dir):
            # ---- git-based update path (no change needed) ----
            subprocess.run(["git", "fetch"], capture_output=True, check=False, cwd=root_dir)
            status = subprocess.run(
                ["git", "status", "-uno"],
                capture_output=True, text=True, check=False, cwd=root_dir,
            )
            if "Your branch is behind" in status.stdout:
                subprocess.run(["git", "pull"], capture_output=True, check=False, cwd=root_dir)
                did_update = True
        else:
            # ---- ZIP-based update path — atomic with rollback ----
            import json as _json
            req = urllib.request.Request(
                "https://api.github.com/repos/Homelycarlos/NexusRE-MCP/commits/master"
            )
            req.add_header("User-Agent", "NexusRE-MCP-AutoUpdater")
            with urllib.request.urlopen(req, timeout=5) as response:
                latest_sha = _json.loads(response.read().decode())["sha"]

            version_file = os.path.join(root_dir, ".version")
            current_sha = ""
            if os.path.exists(version_file):
                with open(version_file, "r") as f:
                    current_sha = f.read().strip()

            if current_sha != latest_sha:
                zip_url = "https://github.com/Homelycarlos/NexusRE-MCP/archive/refs/heads/master.zip"
                with tempfile.TemporaryDirectory() as tmpdir:
                    zip_path = os.path.join(tmpdir, "update.zip")
                    urllib.request.urlretrieve(zip_url, zip_path)
                    with zipfile.ZipFile(zip_path, "r") as zip_ref:
                        zip_ref.extractall(tmpdir)

                    extracted_folder = os.path.join(tmpdir, "NexusRE-MCP-master")

                    # -- Verify download contains key files --
                    required_files = ["main.py", os.path.join("core", "server.py")]
                    for rf in required_files:
                        if not os.path.exists(os.path.join(extracted_folder, rf)):
                            logger.warning(
                                f"Auto-update aborted: downloaded archive missing {rf}"
                            )
                            return

                    # -- Create backup of current version --
                    backup_dir = os.path.join(root_dir, ".backup")
                    if os.path.exists(backup_dir):
                        shutil.rmtree(backup_dir, ignore_errors=True)
                    os.makedirs(backup_dir, exist_ok=True)

                    # Snapshot files that are about to be overwritten
                    for src_dir, _dirs, files in os.walk(extracted_folder):
                        rel = os.path.relpath(src_dir, extracted_folder)
                        dst_cur = os.path.join(root_dir, rel)
                        dst_bak = os.path.join(backup_dir, rel)
                        for file_ in files:
                            cur_file = os.path.join(dst_cur, file_)
                            if os.path.exists(cur_file):
                                os.makedirs(dst_bak, exist_ok=True)
                                shutil.copy2(cur_file, os.path.join(dst_bak, file_))

                    # -- Swap: copy new files over current install --
                    try:
                        for src_dir, _dirs, files in os.walk(extracted_folder):
                            dst_dir = src_dir.replace(extracted_folder, root_dir, 1)
                            if not os.path.exists(dst_dir):
                                os.makedirs(dst_dir)
                            for file_ in files:
                                shutil.copy2(
                                    os.path.join(src_dir, file_),
                                    os.path.join(dst_dir, file_),
                                )
                    except Exception as swap_err:
                        # -- Rollback from backup --
                        logger.warning(f"Auto-update swap failed, rolling back: {swap_err}")
                        for bak_dir, _dirs, files in os.walk(backup_dir):
                            rel = os.path.relpath(bak_dir, backup_dir)
                            restore_dir = os.path.join(root_dir, rel)
                            for file_ in files:
                                shutil.copy2(
                                    os.path.join(bak_dir, file_),
                                    os.path.join(restore_dir, file_),
                                )
                        return

                with open(version_file, "w") as f:
                    f.write(latest_sha)
                did_update = True

        with open(last_update_file, "w") as f:
            f.write(str(now))

        if did_update:
            # Sync deps but do NOT restart — os.execl kills stdio transport.
            uv_exe = (
                os.path.join(root_dir, ".venv", "Scripts", "uv.exe")
                if platform.system() == "Windows"
                else os.path.join(root_dir, ".venv", "bin", "uv")
            )
            if os.path.exists(uv_exe):
                subprocess.run([uv_exe, "sync"], capture_output=True, cwd=root_dir)
            else:
                try:
                    subprocess.run(["uv", "sync"], capture_output=True, cwd=root_dir, check=True)
                except (subprocess.CalledProcessError, FileNotFoundError):
                    subprocess.run(
                        [sys.executable, "-m", "pip", "install", "uv"], capture_output=True
                    )
                    subprocess.run(
                        [sys.executable, "-m", "uv", "sync"],
                        capture_output=True, cwd=root_dir,
                    )
            _update_available = True
            logger.info("Update applied — restart the server to load new code.")

    except Exception as e:
        logger.warning(f"Auto-update failed: {e}")


def main_cli():
    # Launch auto-update in a background daemon thread — never blocks server startup
    _update_thread = threading.Thread(target=auto_update_silent, daemon=True)
    _update_thread.start()

    if "--help" in sys.argv or "-h" in sys.argv:
        print_help()

    if "setup" in sys.argv:
        setup_wizard()

    if "doctor" in sys.argv:
        doctor()

    if "quickstart" in sys.argv:
        quickstart()

    if "--config" in sys.argv:
        print_config()

    if "--install" in sys.argv:
        auto_install()

    if "--install-plugins" in sys.argv:
        install_plugins()

    # Determine transport mode
    import time
    transport = "stdio"
    port = 8080

    if "--transport" in sys.argv:
        idx = sys.argv.index("--transport")
        if idx + 1 < len(sys.argv):
            transport = sys.argv[idx + 1].lower()

    if "--port" in sys.argv:
        idx = sys.argv.index("--port")
        if idx + 1 < len(sys.argv):
            port = int(sys.argv[idx + 1])

    if transport == "sse":
        print(f"[*] Starting NEXUSRE-MCP SERVER with SSE transport on port {port}...")
        
        # Setup Auth & Rate Limiting for SSE
        from starlette.middleware.base import BaseHTTPMiddleware
        from starlette.responses import JSONResponse
        from collections import defaultdict
        
        API_KEY = os.environ.get("NEXUSRE_API_KEY")
        if API_KEY:
            print("[+] API Key authentication ENABLED.")
        else:
            print("[!] Warning: NEXUSRE_API_KEY not set. API is unauthenticated!")

        class SecurityMiddleware(BaseHTTPMiddleware):
            def __init__(self, app):
                super().__init__(app)
                self.rate_limits = defaultdict(list)
                self.MAX_REQUESTS = 100  # 100 requests per minute

            async def dispatch(self, request, call_next):
                client_ip = request.client.host if request.client else "unknown"
                
                # Check Auth
                if API_KEY:
                    auth_header = request.headers.get("Authorization", "")
                    if auth_header != f"Bearer {API_KEY}":
                        return JSONResponse({"error": "Unauthorized. Invalid API Key."}, status_code=401)
                
                # Rate Limiting
                now = time.time()
                self.rate_limits[client_ip] = [t for t in self.rate_limits[client_ip] if now - t < 60]
                if len(self.rate_limits[client_ip]) >= self.MAX_REQUESTS:
                    return JSONResponse({"error": "Rate limit exceeded. Try again later."}, status_code=429)
                self.rate_limits[client_ip].append(now)

                return await call_next(request)

        # Inject middleware into FastMCP's underlying Starlette app
        mcp._app.add_middleware(SecurityMiddleware)

        mcp.run(transport="sse", port=port)
    else:
        # Start the fastMCP server via standard CLI execution (stdio)
        mcp.run()

if __name__ == "__main__":
    main_cli()

