"""session_tools tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger



# ═══════════════════════════════════════════════════════════════════════════════
# Session Management
# ═══════════════════════════════════════════════════════════════════════════════

def init_session(session_id: str, backend: str, binary_path: str, architecture: str = "x86_64", backend_url: str = "") -> str:
    """
    Initialize a new NexusRE session.
    Supported backends: ida, ghidra, x64dbg, binja, radare2, frida, cheatengine, gdb, kernel, dma.
    If backend_url is empty, the default port for the backend is used automatically.
    """
    try:
        session_manager.create_session(session_id, backend, binary_path, architecture, backend_url)
        return f"Session {session_id} successfully created."
    except Exception as e:
        return json.dumps(handle_error(e))

def list_sessions() -> Any:
    """List all active NexusRE sessions and which is the default."""
    return {"sessions": session_manager.list_sessions()}

def set_default_session(session_id: str) -> Any:
    """Set a session as the default so you don't have to pass session_id every time."""
    success = session_manager.set_default(session_id)
    if success:
        return {"success": True, "message": f"{session_id} is now the default session."}
    return {"success": False, "message": f"Session {session_id} not found."}

def check_backends() -> Any:
    """Ping all known backend ports (10101-10105) and report which are alive."""
    import socket
    ports = {"ida": 10101, "ghidra": 10102, "x64dbg": 10103, "binja": 10104, "cheatengine": 10105, "exdnspy": 10106}
    results = {}
    for name, port in ports.items():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1)
            s.connect(("127.0.0.1", port))
            s.close()
            results[name] = {"port": port, "status": "ALIVE"}
        except Exception:
            results[name] = {"port": port, "status": "DEAD"}
    return {"backends": results}


# ═══════════════════════════════════════════════════════════════════════════════
# 15. AUTO-SESSION DETECTION
# ═══════════════════════════════════════════════════════════════════════════════

def detect_backends() -> Any:
    """
    Probe all known ports (IDA:10101, Ghidra:10102, x64dbg:10103, etc.)
    and auto-create sessions for any detected running backends.
    Zero configuration — just run this and start working.
    """
    try:
        from core.auto_session import auto_create_sessions
        results = auto_create_sessions(session_manager)
        active = [r for r in results if r["status"] in ("created", "already_exists")]
        return {
            "detected": results,
            "active_count": len(active),
            "message": f"Found {len(active)} active backend(s). Sessions ready." if active
                       else "No backends detected. Start IDA/Ghidra/x64dbg and try again."
        }
    except Exception as e:
        return handle_error(e)


def server_status() -> str:
    """
    Health check dashboard showing:
    - Connected backends (with live port probing)
    - Active sessions
    - Cache stats
    - Diff log count
    - Similarity index size
    """
    try:
        from core.auto_session import detect_running_backends
        from core.cache import decompile_cache, function_cache, disasm_cache

        lines = []
        lines.append("╔══════════════════════════════════════╗")
        lines.append("║     NEXUSRE-MCP SERVER STATUS        ║")
        lines.append("╚══════════════════════════════════════╝")
        lines.append("")

        # Backend status
        lines.append("🔌 BACKENDS:")
        backends = detect_running_backends()
        backend_names = {b["backend"] for b in backends}
        all_backends = [
            ("IDA Pro", "ida", 10101),
            ("Ghidra", "ghidra", 10102),
            ("x64dbg", "x64dbg", 10103),
            ("Binary Ninja", "binja", 10104),
            ("Cheat Engine", "cheatengine", 10105),
        ]
        for display_name, backend_id, port in all_backends:
            status = "🟢 ONLINE" if backend_id in backend_names else "🔴 offline"
            lines.append(f"  {display_name:20s} :{port:<5d}  {status}")
        lines.append("")

        # Sessions
        sessions = session_manager.list_sessions()
        lines.append(f"📋 SESSIONS: {len(sessions)}")
        for s in sessions[:5]:
            lines.append(f"  {s['session_id']:20s} → {s['backend']:10s}")
        lines.append("")

        # Cache
        lines.append("💾 CACHE:")
        for name, cache in [("Decompile", decompile_cache), ("Function", function_cache), ("Disasm", disasm_cache)]:
            stats = cache.stats()
            lines.append(f"  {name:12s} {stats['size']:4d}/{stats['max_size']}  hit rate: {stats['hit_rate']}")
        lines.append("")

        # Diff log
        try:
            from core.diff_engine import diff_engine
            history = diff_engine.get_history(limit=0)
            lines.append(f"📝 DIFF LOG: {len(history)} entries")
        except Exception:
            lines.append("📝 DIFF LOG: unavailable")

        # Similarity index
        try:
            from core.similarity import similarity_engine
            count = similarity_engine.index_count()
            lines.append(f"🧠 SIMILARITY INDEX: {count} functions indexed")
        except Exception:
            lines.append("🧠 SIMILARITY INDEX: unavailable")

        return "\n".join(lines)
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# CONSOLIDATED ROUTER TOOLS (Limit Bypass)
# ═══════════════════════════════════════════════════════════════════════════════

@mcp.tool()
@audit_log
async def session_management_tools(
    action: Literal["init_session", "list_sessions", "set_default_session", "check_backends", "detect_backends", "server_status"],
    session_id: str = None, backend: str = None, binary_path: str = None, architecture: str = "x86_64", backend_url: str = ""
) -> Any:
    """Consolidated router for managing AI sessions and backend connectivity."""
    if action == "init_session": return init_session(session_id, backend, binary_path, architecture, backend_url)
    elif action == "list_sessions": return list_sessions()
    elif action == "set_default_session": return set_default_session(session_id)
    elif action == "check_backends": return check_backends()
    elif action == "detect_backends": return detect_backends()
    elif action == "server_status": return server_status()
    else: return {"error": f"Unknown session_management action: {action}"}
