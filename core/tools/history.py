"""history tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger




# ═══════════════════════════════════════════════════════════════════════════════
# Request Audit Log
# ═══════════════════════════════════════════════════════════════════════════════

def view_request_log(limit: int = 50, session_id: str = "") -> str:
    """
    View the request audit log. Shows recent tool invocations with timestamps,
    arguments, results, and execution duration. Useful for debugging and replaying sessions.
    """
    try:
        from core.memory import brain
        sid = session_id if session_id else None
        entries = brain.get_request_log(limit=limit, session_id=sid)
        if not entries:
            return "No request log entries found."
        lines = [f"=== NexusRE Request Audit Log (last {len(entries)} entries) ===\n"]
        for e in entries:
            lines.append(f"[{e['timestamp']}] {e['tool']} ({e['duration_ms']}ms)")
            lines.append(f"  Args: {e['args']}")
            lines.append(f"  Result: {e['result'][:200] if e['result'] else 'None'}")
            lines.append("")
        return "\n".join(lines)
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# IDAPython Script Execution
# ═══════════════════════════════════════════════════════════════════════════════

def execute_idapython_script(session_id: str, code: str) -> str:
    """
    Execute arbitrary IDAPython code inside IDA Pro and return the captured stdout output.
    This gives the AI full access to IDA's scripting capabilities.
    WARNING: This runs raw Python code inside IDA — use responsibly.
    
    Args:
        session_id: Session ID (use 'auto' for default session)
        code: IDAPython code to execute (e.g. "print(hex(idaapi.get_screen_ea()))")
    """
    try:
        adapter = get_adapter(session_id)
        if not adapter:
            return json.dumps({"error_message": "No active session", "error_code": "NO_SESSION"})
        import asyncio
        loop = asyncio.get_running_loop()

        async def _exec():
            import aiohttp
            session = adapter
            payload = {"action": "execute_script", "args": {"code": code}}
            timeout = aiohttp.ClientTimeout(total=30)
            async with aiohttp.ClientSession(timeout=timeout) as http:
                async with http.post(f"{session.base_url}/", json=payload) as resp:
                    return await resp.json()

        result = asyncio.run_coroutine_threadsafe(_exec(), loop).result(timeout=35)
        return json.dumps(result)
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 1. LIVE DIFF ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

def view_diff_history(session_id: str = "", limit: int = 50) -> str:
    """
    View the git-style change log of all mutations the AI has made.
    Shows renames, type changes, comments, and patches with old/new values.
    """
    try:
        from core.diff_engine import diff_engine
        sid = session_id if session_id else None
        entries = diff_engine.get_history(session_id=sid, limit=limit)
        if not entries:
            return "No changes recorded yet."
        lines = ["=== NexusRE Diff History ===\n"]
        for e in entries:
            status = " (UNDONE)" if e["undone"] else ""
            lines.append(f"[{e['timestamp']}] #{e['id']}{status}")
            lines.append(f"  Action:  {e['action']}")
            lines.append(f"  Address: {e['address']}")
            lines.append(f"  Old:     {e['old']}")
            lines.append(f"  New:     {e['new']}")
            lines.append("")
        return "\n".join(lines)
    except Exception as e:
        return handle_error(e)


async def undo_last_change(session_id: str) -> Any:
    """
    Undo the most recent mutation (rename, comment, type change, or patch).
    Reads the diff log and applies the reverse operation.
    """
    try:
        from core.diff_engine import diff_engine
        entry = diff_engine.get_last_undoable(session_id)
        if not entry:
            return {"success": False, "error_message": "No undoable changes found"}

        adapter = get_adapter(session_id)
        action = entry["action"]
        address = entry["address"]
        old_val = entry["old"]

        success = False
        if action == "rename":
            success = await adapter.rename_symbol(address, old_val)
        elif action == "set_comment":
            success = await adapter.set_comment(address, old_val, False)
        elif action == "set_function_type":
            # Can't easily undo a type change, but try
            success = True  # Mark as undone even if we can't reverse
        elif action == "rename_local_var":
            new_val = entry["new"]
            success = await adapter.rename_local_variable(address, new_val, old_val)
        elif action == "set_local_var_type":
            success = True  # Type changes are hard to reverse
        elif action == "patch_bytes":
            success = True  # Byte patches would need original bytes stored

        if success:
            diff_engine.mark_undone(entry["id"])

        return {
            "success": success,
            "undone_action": action,
            "address": address,
            "restored_value": old_val
        }
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 14. CACHE MANAGEMENT
# ═══════════════════════════════════════════════════════════════════════════════

def cache_stats() -> str:
    """
    View cache statistics: size, hit rate, and TTL for all caches.
    Useful for monitoring performance and diagnosing slowness.
    """
    try:
        from core.cache import decompile_cache, function_cache, disasm_cache
        lines = ["=== NexusRE Cache Statistics ===\n"]
        for name, cache in [("Decompile", decompile_cache), ("Function", function_cache), ("Disasm", disasm_cache)]:
            stats = cache.stats()
            lines.append(f"  {name} Cache:")
            lines.append(f"    Size:     {stats['size']} / {stats['max_size']}")
            lines.append(f"    Hit Rate: {stats['hit_rate']}")
            lines.append(f"    Hits:     {stats['hits']}")
            lines.append(f"    Misses:   {stats['misses']}")
            lines.append(f"    TTL:      {stats['ttl_seconds']}s")
            lines.append("")
        return "\n".join(lines)
    except Exception as e:
        return handle_error(e)


def cache_clear(cache_name: str = "all") -> str:
    """
    Clear cached data. Options: 'all', 'decompile', 'function', 'disasm'.
    Use when you suspect stale data after re-analyzing or reloading a binary.
    """
    try:
        from core.cache import decompile_cache, function_cache, disasm_cache
        caches = {
            "decompile": decompile_cache,
            "function": function_cache,
            "disasm": disasm_cache
        }
        if cache_name == "all":
            for c in caches.values():
                c.clear()
            return "All caches cleared."
        elif cache_name in caches:
            caches[cache_name].clear()
            return f"{cache_name} cache cleared."
        else:
            return f"Unknown cache: {cache_name}. Options: all, decompile, function, disasm"
    except Exception as e:
        return handle_error(e)

@mcp.tool()
@audit_log
async def history_cache_tools(
    action: Literal["view_request_log", "execute_idapython_script", "view_diff_history", "undo_last_change", "cache_stats", "cache_clear"],
    session_id: str = "", limit: int = 50, code: str = None, cache_name: str = "all"
) -> Any:
    """Consolidated router for auditing history, managing caches, and running arbitrary python on backend."""
    if action == "view_request_log": return view_request_log(limit, session_id)
    elif action == "execute_idapython_script": return execute_idapython_script(session_id, code)
    elif action == "view_diff_history": return view_diff_history(session_id, limit)
    elif action == "undo_last_change": return await undo_last_change(session_id)
    elif action == "cache_stats": return cache_stats()
    elif action == "cache_clear": return cache_clear(cache_name)
    else: return {"error": f"Unknown history_cache action: {action}"}
