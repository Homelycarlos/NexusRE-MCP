"""
Headless install/uninstall commands used by the Windows installer.

    python -m core.manage install [--clients detected|all|none] [--no-plugins] [--deep]
    python -m core.manage uninstall [--no-plugins]
    python -m core.manage check

Only the standard library is imported up front, so uninstalling still works
when the dependencies are broken.
Exit codes: 0 = ok, 1 = finished with problems.
"""

import argparse
import importlib.util
import os
import sys
import time

from core.clients import MANUAL_CLIENTS, SERVER_NAME, _read, inject_server, iter_clients, remove_server
from core.setup_scanner import (deep_scan_for_re_tools, do_install_plugins, do_remove_plugins,
                                fast_scan_for_re_tools)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _report(client, results, errors):
    for r in results:
        status = r["status"]
        if status.startswith("error:"):
            errors.append(f"{client.name}: {status[6:]}")
            print(f"  [-] {errors[-1]}\n      {r['path']}")
        elif status in ("installed", "already", "removed"):
            print(f"  [+] {client.name}: {'up to date' if status == 'already' else status}")


async def _handshake() -> int:
    """Start the real server the way an assistant does and count its tools."""
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    params = StdioServerParameters(command=sys.executable, args=[os.path.join(ROOT, "main.py")])
    with open(os.devnull, "w") as quiet:
        async with stdio_client(params, errlog=quiet) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return len((await session.list_tools()).tools)


def _self_test() -> list:
    import asyncio
    print("MCP server")
    try:
        count = asyncio.run(asyncio.wait_for(_handshake(), 120))
    except BaseException as e:      # anyio wraps failures in exception groups
        if isinstance(e, KeyboardInterrupt):
            raise
        while getattr(e, "exceptions", None):
            e = e.exceptions[0]
        error = f"the MCP server did not start: {type(e).__name__}: {e}"
        print(f"  [-] {error}")
        return [error]
    print(f"  [+] started and answered with {count} tools")
    return []


def install(args) -> list:
    # Stop the background updater replacing files during or right after install.
    with open(os.path.join(ROOT, ".last_update"), "w") as f:
        f.write(str(time.time()))
    errors = _self_test()
    if errors:
        return errors       # don't point any assistant at a server that can't run
    if args.clients != "none":
        print("AI assistants")
        block = {"command": sys.executable, "args": [os.path.join(ROOT, "main.py")]}
        for client in iter_clients():
            _report(client, inject_server(client, block, only_if_detected=args.clients == "detected"), errors)
        print("  These need a manual step: " + ", ".join(name for name, _ in MANUAL_CLIENTS))
    if not args.no_plugins:
        print("Reverse-engineering tools")
        tools = deep_scan_for_re_tools() if args.deep else fast_scan_for_re_tools()
        do_install_plugins(tools, errors=errors)
        if not any(d["paths"] for d in tools.values()):
            print("  none found")
    return errors


def uninstall(args) -> list:
    errors: list = []
    print("AI assistants")
    for client in iter_clients():
        _report(client, remove_server(client), errors)
    if not args.no_plugins:
        print("Reverse-engineering tools")
        do_remove_plugins(fast_scan_for_re_tools(), errors)
    return errors


def check(args) -> list:
    errors: list = []
    print("Python packages")
    for mod, required in (("mcp", True), ("pydantic", True), ("aiohttp", True), ("aiosqlite", True),
                          ("frida", False), ("capstone", False), ("keystone", False), ("unicorn", False),
                          ("pymem", False), ("yara", False), ("r2pipe", False)):
        if importlib.util.find_spec(mod):
            print(f"  [+] {mod}")
        else:
            print(f"  [-] {mod} is missing" + ("" if required else " (optional)"))
            if required:
                errors.append(f"{mod} is missing")
    if not errors:
        errors += _self_test()
    print("AI assistants")
    for client in iter_clients():
        if not client.is_detected():
            continue
        try:
            texts = [_read(p) for p in client.paths]
        except (OSError, UnicodeDecodeError) as e:
            errors.append(f"{client.name}: {e}")
            continue
        ours = [t for t in texts if SERVER_NAME in t]
        # Paths are JSON-escaped in every format we write.
        here = ROOT.replace("\\", "\\\\").lower()
        if not ours:
            state = "[ ] not configured"
        elif any(here in t.lower() for t in ours):
            state = "[+] configured"
        else:
            state = "[!] configured for a different NexusRE folder"
        print(f"  {state}: {client.name}")
    print("Reverse-engineering tools")
    for name, data in fast_scan_for_re_tools().items():
        if data["paths"]:
            print(f"  [+] {name}: {data['paths'][0]}")
    return errors


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="core.manage")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("install")
    p.add_argument("--clients", choices=["detected", "all", "none"], default="detected")
    p.add_argument("--no-plugins", action="store_true")
    p.add_argument("--deep", action="store_true")
    p.set_defaults(func=install)
    p = sub.add_parser("uninstall")
    p.add_argument("--no-plugins", action="store_true")
    p.set_defaults(func=uninstall)
    sub.add_parser("check").set_defaults(func=check)
    args = parser.parse_args(argv)
    errors = args.func(args)
    if errors:
        print(f"\n{len(errors)} problem(s):")
        for e in errors:
            print(f"  - {e}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
