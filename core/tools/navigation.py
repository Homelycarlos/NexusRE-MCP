"""navigation tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger



# ═══════════════════════════════════════════════════════════════════════════════
# Decompilation & Function Listing
# ═══════════════════════════════════════════════════════════════════════════════

async def get_function(session_id: str, address: str) -> Any:
    """Get complete details for a specific function by address."""
    try:
        adapter = get_adapter(session_id)
        func = await adapter.get_function(address)
        if func:
            return func.model_dump()
        return None
    except Exception as e:
        return handle_error(e)

async def get_current_address(session_id: str) -> Any:
    """Get the user's currently selected address in the UI."""
    try:
        adapter = get_adapter(session_id)
        addr = await adapter.get_current_address()
        return {"address": addr}
    except Exception as e:
        return handle_error(e)

async def get_current_function(session_id: str) -> Any:
    """Get the user's currently selected function in the UI."""
    try:
        adapter = get_adapter(session_id)
        addr = await adapter.get_current_function()
        return {"address": addr}
    except Exception as e:
        return handle_error(e)

async def list_functions(session_id: str, offset: int = 0, limit: int = 100, filter_str: Optional[str] = None) -> Any:
    """List all functions in the current binary with pagination."""
    try:
        adapter = get_adapter(session_id)
        funcs = await adapter.list_functions(offset, limit, filter_str)
        return [f.model_dump() for f in funcs]
    except Exception as e:
        return handle_error(e)

# ═══════════════════════════════════════════════════════════════════════════════
# Cross-References
# ═══════════════════════════════════════════════════════════════════════════════

async def get_xrefs(session_id: str, address: str) -> Any:
    """Get all cross-references to and from the given address."""
    try:
        adapter = get_adapter(session_id)
        xrefs = await adapter.get_xrefs(address)
        return [x.model_dump(by_alias=True) for x in xrefs]
    except Exception as e:
        return handle_error(e)

async def get_callees(session_id: str, address: str) -> Any:
    """Get all functions called (callees) by the function at the given address."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "get_callees"): return handle_error(Exception("Active backend adapter does not support this."))
        return {"callees": await adapter.get_callees(address)}
    except Exception as e: return handle_error(e)

async def get_callers(session_id: str, address: str) -> Any:
    """Get all functions that call the given address (callers)."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "get_callers"): return handle_error(Exception("Active backend adapter does not support this."))
        return {"callers": await adapter.get_callers(address)}
    except Exception as e: return handle_error(e)


async def get_complexity(session_id: str, address: str) -> Any:
    """Get cyclomatic complexity and basic block graph data for a function."""
    try:
        adapter = get_adapter(session_id)
        if hasattr(adapter, "get_complexity"):
            return await adapter.get_complexity(address)
        return {"error": "get_complexity not supported by this backend"}
    except Exception as e:
        return handle_error(e)

@mcp.tool()
@audit_log
async def function_navigation_tools(
    action: Literal["get_function", "get_current_address", "get_current_function", "get_xrefs", "get_callees", "get_callers", "list_functions", "get_complexity"],
    session_id: str, address: str = None, offset: int = 0, limit: int = 100, filter_str: Optional[str] = None
) -> Any:
    """Consolidated router for binary navigation and cross-reference mapping."""
    if action == "get_function": return await get_function(session_id, address)
    elif action == "get_current_address": return await get_current_address(session_id)
    elif action == "get_current_function": return await get_current_function(session_id)
    elif action == "get_xrefs": return await get_xrefs(session_id, address)
    elif action == "get_callees": return await get_callees(session_id, address)
    elif action == "get_callers": return await get_callers(session_id, address)
    elif action == "list_functions": return await list_functions(session_id, offset, limit, filter_str)
    elif action == "get_complexity": return await get_complexity(session_id, address)
    else: return {"error": f"Unknown function_navigation action: {action}"}
