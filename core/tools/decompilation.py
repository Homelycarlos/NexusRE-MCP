"""decompilation tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger



async def decompile_function(session_id: str, address: str) -> Any:
    """Decompile a function at the given address and return C pseudocode."""
    try:
        from core.cache import decompile_cache
        cache_key = f"{session_id}:decomp:{address}"
        cached = decompile_cache.get(cache_key)
        if cached is not None:
            return {"decompiled": cached, "cached": True}
        adapter = get_adapter(session_id)
        code = await adapter.decompile_function(address)
        if code:
            decompile_cache.set(cache_key, code)
        return {"decompiled": code}
    except Exception as e:
        return handle_error(e)

async def disassemble_at(session_id: str, address: str) -> Any:
    """Disassemble the function or block at the given address. Returns structured instruction data."""
    try:
        from core.cache import disasm_cache
        cache_key = f"{session_id}:disasm:{address}"
        cached = disasm_cache.get(cache_key)
        if cached is not None:
            return cached
        adapter = get_adapter(session_id)
        instructions = await adapter.disassemble_at(address)
        result = [i.model_dump() for i in instructions]
        if result:
            disasm_cache.set(cache_key, result)
        return result
    except Exception as e:
        return handle_error(e)

async def extract_microcode(session_id: str, address: str) -> Any:
    """Extract Hex-Rays raw microcode (m-code) at the given address."""
    try:
        adapter = get_adapter(session_id)
        # Check if adapter supports it (IDA specific currently)
        if hasattr(adapter, "extract_microcode"):
            code = await adapter.extract_microcode(address)
            return {"microcode": code}
        return {"error": "extract_microcode not supported by this backend"}
    except Exception as e:
        return handle_error(e)


async def batch_decompile(session_id: str, addresses: list[str]) -> Any:
    """Batch decompile multiple functions at once."""
    try:
        adapter = get_adapter(session_id)
        codes = await adapter.batch_decompile(addresses)
        return {"results": codes}
    except Exception as e:
        return handle_error(e)

async def analyze_functions(session_id: str, addresses: list[str]) -> Any:
    """Trigger background analysis on a list of function addresses."""
    try:
        adapter = get_adapter(session_id)
        success = await adapter.analyze_functions(addresses)
        return {"success": success}
    except Exception as e:
        return handle_error(e)

@mcp.tool()
@audit_log
async def decompilation_tools(
    action: Literal["decompile_function", "disassemble_at", "batch_decompile", "analyze_functions", "extract_microcode"],
    session_id: str, address: str = None, addresses: list = None
) -> Any:
    """Consolidated router for fetching assembly and decompiled pseudo-code."""
    if action == "decompile_function": return await decompile_function(session_id, address)
    elif action == "disassemble_at": return await disassemble_at(session_id, address)
    elif action == "batch_decompile": return await batch_decompile(session_id, addresses)
    elif action == "analyze_functions": return await analyze_functions(session_id, addresses)
    elif action == "extract_microcode": return await extract_microcode(session_id, address)
    else: return {"error": f"Unknown decompilation action: {action}"}
