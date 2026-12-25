"""structural tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger



async def get_xrefs_to_field(session_id: str, struct_name: str, field_name: str) -> Any:
    """Get all cross references to a named struct field."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "get_xrefs_to_field"): return handle_error(Exception("Active backend adapter does not support this."))
        return {"xrefs": await adapter.get_xrefs_to_field(struct_name, field_name)}
    except Exception as e: return handle_error(e)

async def declare_c_type(session_id: str, c_declaration: str) -> Any:
    """Create/update a local type from a C declaration (e.g. typedef struct)."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "declare_c_type"): return handle_error(Exception("Active backend adapter does not support this."))
        success = await adapter.declare_c_type(c_declaration)
        return {"success": success}
    except Exception as e: return handle_error(e)

async def get_stack_frame_variables(session_id: str, address: str) -> Any:
    """Retrieve the stack frame variables for a given function."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "get_stack_frame_variables"): return handle_error(Exception("Active backend adapter does not support this."))
        return {"variables": await adapter.get_stack_frame_variables(address)}
    except Exception as e: return handle_error(e)

async def list_local_types(session_id: str) -> Any:
    """List all Local types in the database."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "list_local_types"): return handle_error(Exception("Active backend adapter does not support this."))
        return {"types": await adapter.list_local_types()}
    except Exception as e: return handle_error(e)

async def get_defined_structures(session_id: str) -> Any:
    """Return a list of all defined structures."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "get_defined_structures"): return handle_error(Exception("Active backend adapter does not support this."))
        return {"structures": await adapter.get_defined_structures()}
    except Exception as e: return handle_error(e)

async def analyze_struct_detailed(session_id: str, name: str) -> Any:
    """Detailed analysis of a structure with all fields."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "analyze_struct_detailed"): return handle_error(Exception("Active backend adapter does not support this."))
        return {"structure": await adapter.analyze_struct_detailed(name)}
    except Exception as e: return handle_error(e)

async def define_struct(session_id: str, name: str, fields: list) -> Any:
    """
    Create a C struct in the static analyzer (IDA/Ghidra).
    Example fields format: [{"name": "health", "type": "float", "offset": "0x120"}]
    """
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "define_struct"):
             return handle_error(Exception("Active backend adapter does not support struct definitions natively yet."))
        success = await adapter.define_struct(name, fields)
        return {"success": success}
    except Exception as e:
        return handle_error(e)

async def guess_struct(session_id: str, address: str) -> Any:
    """Analyze pointer dereferences in a function to auto-recover a C-struct."""
    try:
        adapter = get_adapter(session_id)
        if hasattr(adapter, "guess_struct"):
            struct_data = await adapter.guess_struct(address)
            return {"struct": struct_data}
        return {"error": "guess_struct not supported by this backend"}
    except Exception as e:
        return handle_error(e)

@mcp.tool()
@audit_log
async def structural_tools(
    action: Literal["get_stack_frame_variables", "list_local_types", "get_defined_structures", "analyze_struct_detailed", "get_xrefs_to_field", "declare_c_type", "define_struct", "guess_struct"],
    session_id: str, address: str = None, struct_name: str = None, field_name: str = None, name: str = None, c_declaration: str = None, fields: list = None
) -> Any:
    """Consolidated router for analyzing and creating memory structures and frames."""
    if action == "get_stack_frame_variables": return await get_stack_frame_variables(session_id, address)
    elif action == "list_local_types": return await list_local_types(session_id)
    elif action == "get_defined_structures": return await get_defined_structures(session_id)
    elif action == "analyze_struct_detailed": return await analyze_struct_detailed(session_id, name)
    elif action == "get_xrefs_to_field": return await get_xrefs_to_field(session_id, struct_name, field_name)
    elif action == "declare_c_type": return await declare_c_type(session_id, c_declaration)
    elif action == "define_struct": return await define_struct(session_id, name, fields)
    elif action == "guess_struct": return await guess_struct(session_id, address)
    else: return {"error": f"Unknown structural action: {action}"}
