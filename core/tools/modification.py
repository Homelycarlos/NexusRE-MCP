"""modification tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger



# ═══════════════════════════════════════════════════════════════════════════════
# Modification & Refactoring
# ═══════════════════════════════════════════════════════════════════════════════

async def rename_symbol(session_id: str, address: str, name: str) -> Any:
    """Rename a symbol or function at the specified address."""
    try:
        adapter = get_adapter(session_id)
        # Get old name for diff log
        old_name = "unknown"
        try:
            func = await adapter.get_function(address)
            if func:
                old_name = getattr(func, 'name', None) or (func.get('name') if isinstance(func, dict) else 'unknown')
        except Exception:
            pass
        success = await adapter.rename_symbol(address, name)
        if success:
            from core.diff_engine import diff_engine
            diff_engine.record(session_id, "rename", address, old_name, name)
            # Pattern Learning: auto-index the function for similarity search
            if old_name.startswith("sub_") or old_name.startswith("FUN_"):
                try:
                    from core.similarity import similarity_engine
                    from core.cache import decompile_cache
                    session = session_manager.get_session(session_id)
                    binary_name = session.binary_path.split("\\")[-1].split("/")[-1] if session else "unknown"
                    # Try cache first, then decompile
                    cache_key = f"{session_id}:decomp:{address}"
                    code = decompile_cache.get(cache_key)
                    if not code:
                        code = await adapter.decompile_function(address)
                        if code:
                            decompile_cache.set(cache_key, code)
                    if code and len(code) > 20:
                        similarity_engine.index_function(session_id, binary_name, address, name, code)
                        logger.info(f"Pattern learned: {name} @ {address}")
                except Exception:
                    pass  # Pattern learning is best-effort
            # Invalidate function cache for this address
            from core.cache import function_cache
            function_cache.invalidate(f"{session_id}:func:{address}")
        return {"success": success}
    except Exception as e:
        return handle_error(e)

async def set_comment(session_id: str, address: str, comment: str, repeatable: bool = False) -> Any:
    """Set a comment at the given address. Use repeatable=True for comments that propagate to xrefs."""
    try:
        adapter = get_adapter(session_id)
        success = await adapter.set_comment(address, comment, repeatable)
        if success:
            from core.diff_engine import diff_engine
            diff_engine.record(session_id, "set_comment", address, "", comment)
        return {"success": success}
    except Exception as e:
        return handle_error(e)

async def set_function_type(session_id: str, address: str, signature: str) -> Any:
    """Apply a C function prototype/signature to the function at the given address."""
    try:
        adapter = get_adapter(session_id)
        success = await adapter.set_function_type(address, signature)
        if success:
            from core.diff_engine import diff_engine
            diff_engine.record(session_id, "set_function_type", address, "", signature)
        return {"success": success}
    except Exception as e:
        return handle_error(e)

async def rename_local_variable(session_id: str, address: str, old_name: str, new_name: str) -> Any:
    """Rename a local variable within a function's decompiled pseudocode."""
    try:
        adapter = get_adapter(session_id)
        success = await adapter.rename_local_variable(address, old_name, new_name)
        if success:
            from core.diff_engine import diff_engine
            diff_engine.record(session_id, "rename_local_var", address, old_name, new_name)
        return {"success": success}
    except Exception as e:
        return handle_error(e)

async def set_local_variable_type(session_id: str, address: str, variable_name: str, new_type: str) -> Any:
    """Set the type of a local variable within a function."""
    try:
        adapter = get_adapter(session_id)
        success = await adapter.set_local_variable_type(address, variable_name, new_type)
        if success:
            from core.diff_engine import diff_engine
            diff_engine.record(session_id, "set_local_var_type", address, variable_name, new_type)
        return {"success": success}
    except Exception as e:
        return handle_error(e)

async def patch_address_assembles(session_id: str, address: str, instructions: str) -> Any:
    """Patch the binary using assembly instructions (separated by ';')."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "patch_address_assembles"): return handle_error(Exception("Active backend adapter does not support this."))
        success = await adapter.patch_address_assembles(address, instructions)
        if success:
            from core.diff_engine import diff_engine
            diff_engine.record(session_id, "patch_asm", address, "<asm>", instructions)
        return {"success": success}
    except Exception as e: return handle_error(e)

async def set_global_variable_type(session_id: str, variable_name: str, new_type: str) -> Any:
    """Set the type of a global variable by its name."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "set_global_variable_type"): return handle_error(Exception("Active backend adapter does not support this."))
        success = await adapter.set_global_variable_type(variable_name, new_type)
        return {"success": success}
    except Exception as e: return handle_error(e)

# ═══════════════════════════════════════════════════════════════════════════════
# Binary Patching
# ═══════════════════════════════════════════════════════════════════════════════

async def patch_bytes(session_id: str, address: str, hex_bytes: str) -> Any:
    """Overwrite physical program memory bytes at a given address (e.g. '90 90' for NOP)."""
    try:
        adapter = get_adapter(session_id)
        success = await adapter.patch_bytes(address, hex_bytes)
        if success:
            from core.diff_engine import diff_engine
            diff_engine.record(session_id, "patch_bytes", address, "<original>", hex_bytes)
        return {"success": success}
    except Exception as e:
        return handle_error(e)

@mcp.tool()
@audit_log
async def modification_tools(
    action: Literal["rename_symbol", "set_comment", "set_function_type", "rename_local_variable", "set_local_variable_type", "patch_address_assembles", "set_global_variable_type", "patch_bytes"],
    session_id: str, address: str = None, name: str = None, comment: str = None, repeatable: bool = False, signature: str = None, old_name: str = None, new_name: str = None, variable_name: str = None, new_type: str = None, instructions: str = None, hex_bytes: str = None
) -> Any:
    """Consolidated router for modifying names, comments, types, and patching assembly/bytes."""
    if action == "rename_symbol": return await rename_symbol(session_id, address, name)
    elif action == "set_comment": return await set_comment(session_id, address, comment, repeatable)
    elif action == "set_function_type": return await set_function_type(session_id, address, signature)
    elif action == "rename_local_variable": return await rename_local_variable(session_id, address, old_name, new_name)
    elif action == "set_local_variable_type": return await set_local_variable_type(session_id, address, variable_name, new_type)
    elif action == "patch_address_assembles": return await patch_address_assembles(session_id, address, instructions)
    elif action == "set_global_variable_type": return await set_global_variable_type(session_id, variable_name, new_type)
    elif action == "patch_bytes": return await patch_bytes(session_id, address, hex_bytes)
    else: return {"error": f"Unknown modification action: {action}"}
