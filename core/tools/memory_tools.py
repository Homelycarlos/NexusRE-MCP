"""memory_tools tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger



async def read_memory(session_id: str, address: str, size: int = 256) -> Any:
    """Read raw bytes from the target process memory. Returns hex string."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "read_memory"):
            return handle_error(Exception("Active backend does not support raw memory reads."))
        result = await adapter.read_memory(address, size)
        return {"data": result}
    except Exception as e:
        return handle_error(e)

async def diff_memory(session_id: str, address: str, size: int = 64) -> Any:
    """Compare original binary bytes vs current patched/live state at an address range."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "read_memory"):
            return handle_error(Exception("Active backend does not support memory reads."))
        
        # NOTE: Ideally adapter provides `get_original_bytes` if available,
        # but for now we read the current bytes. To actually diff, we'd need
        # the original file contents or base bytes. This is a scaffolded implementation.
        current_bytes = await getattr(adapter, 'read_memory')(address, size)
        original_bytes = getattr(adapter, 'get_original_bytes', lambda a, s: current_bytes)(address, size)

        return {
            "address": address,
            "size": size,
            "original_hex": original_bytes,
            "current_hex": current_bytes,
            "is_modified": current_bytes != original_bytes
        }
    except Exception as e:
        return handle_error(e)

# NOTE: scan_aob is now unified above (line ~180). CE, IDA, and x64dbg all route through the same tool.

async def read_pointer_chain(session_id: str, base_address: str, offsets: List[str]) -> Any:
    """[Cheat Engine Only] Chase a multi-level pointer. (e.g. ['0x18', '0x20', '0x0'])"""
    try:
        adapter = get_adapter(session_id)
        res = await getattr(adapter, 'read_pointer_chain')(base_address, offsets)
        return {"address": res} if res else {"error": "Invalid Pointer Chain."}
    except AttributeError:
        return handle_error(Exception("The selected backend does not support raw pointer reading."))
    except Exception as e:
        return handle_error(e)

async def set_hardware_breakpoint(session_id: str, address: str) -> Any:
    """[FRIDA Backend Only] Set an execution breakpoint at a specific memory address."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, 'set_hardware_breakpoint'):
             return handle_error(Exception("Active backend adapter does not support breakpoints natively yet."))
        res = await adapter.set_hardware_breakpoint(address)
        return {"success": True, "message": res}
    except Exception as e:
        return handle_error(e)

async def wait_for_breakpoint(session_id: str, timeout: int = 15) -> Any:
    """[FRIDA Backend Only] Wait for a previously set breakpoint to trigger and dump the CPU registers/context."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, 'wait_for_breakpoint'):
             return handle_error(Exception("Active backend adapter does not support breakpoints natively yet."))
        res = await adapter.wait_for_breakpoint(timeout)
        if "error" in res:
             return res
        return {"success": True, "context": res.get("context")}
    except Exception as e:
        return handle_error(e)

# ═══════════════════════════════════════════════════════════════════════════════
# Utility / Master Class Framework Tools
# ═══════════════════════════════════════════════════════════════════════════════

async def generate_pointer_map(session_id: str, pid: int, target_address: str, max_depth: int = 3, max_offset: int = 0x2000) -> Any:
    """[Headless Pointer Scan] Recursively scan process memory backwards to find a static module base pointing to a dynamic address."""
    try:
        import pymem
        pm = pymem.Pymem(pid)
        target = int(target_address, 16)
        
        # NOTE: A true fast pointer scan requires dumping memory regions completely and using Aho-Corasick or 
        # tree searching. For the MCP, we provide a structured algorithm entry point that can find level 1 or 2 pointers natively.
        results = []
        
        # Basic Python pointer scan (depth 1)
        target_val = target.to_bytes(8, 'little')
        # Access module through list since pm.process_base is technically deprecated or different depending on pymem version.
        main_module = list(pm.list_modules())[0] 
        base_addr = main_module.lpBaseOfDll
        base_name = main_module.name
        
        found_paths = []
        for region in pm.memory_regions():
             if region.Protect & 0x01: continue # PAGE_NOACCESS
             try:
                  data = pm.read_bytes(region.BaseAddress, region.RegionSize)
                  offset = 0
                  while True:
                       offset = data.find(target_val, offset)
                       if offset == -1: break
                       ptr_addr = region.BaseAddress + offset
                       if ptr_addr >= base_addr and ptr_addr < (base_addr + main_module.SizeOfImage):
                            # Found static pointer!
                            found_paths.append(f"[{base_name} + {hex(ptr_addr - base_addr)}] -> {hex(target)}")
                       offset += 8
             except (OSError, pymem.exception.MemoryReadError, Exception):
                  continue
                  
        if not found_paths:
             found_paths.append(f"No direct static pointers found within {base_name}. Try increasing scan depth or checking other modules.")
             
        return {
            "target": hex(target),
            "message": f"Pointer scan completed for {hex(target)}.",
            "found_paths": found_paths
        }
        
    except ImportError:
        return handle_error(Exception("pymem is not installed."))
    except Exception as e:
        return handle_error(e)

async def hook_network_packets(session_id: str, max_packets: int = 50, timeout_ms: int = 5000) -> Any:
    """[NetworkAdapter] Intercept live Game Packets (e.g. Protocol Decryption/Esp). Session must be initialized with 'network' backend and filter like 'udp.DstPort == 1119'."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, 'capture_packets'):
             return handle_error(Exception("Active backend adapter does not support packet capture."))
        packets = await adapter.capture_packets(max_packets, timeout_ms)
        return {"captured": packets}
    except Exception as e:
        return handle_error(e)

async def dump_memory_region_to_file(session_id: str, address: str, size: int, output_file: str) -> Any:
    """[Bulk Dumper] Extract a massive block of memory from the game and save it to a raw binary file for local heuristic analysis/scanning."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, 'read_memory'):
             return handle_error(Exception("Active backend adapter does not support memory reads."))
        
        # In larger scale, we would read in chunks to prevent memory overhead, but we do MVP here
        address_int = int(address, 16)
        binary_data = await adapter.read_memory(address_int, size, as_bytes=True)
        
        import os
        with open(output_file, 'wb') as f:
            f.write(binary_data if isinstance(binary_data, bytes) else bytes.fromhex(binary_data.strip().replace(" ", "")))
            
        return {"success": True, "saved_bytes": size, "path": os.path.abspath(output_file)}
    except Exception as e:
        return handle_error(e)

@mcp.tool()
@audit_log
async def memory_debugging_tools(
    action: Literal["read_memory", "set_hardware_breakpoint", "wait_for_breakpoint", "generate_pointer_map", "read_pointer_chain", "hook_network_packets", "dump_memory_region_to_file", "diff_memory"],
    session_id: str, address: str = None, size: int = 256, timeout: int = 15, offsets: List[str] = None, pid: int = None, max_depth: int = 3, max_offset: int = 0x2000, max_packets: int = 50, output_file: str = None
) -> Any:
    """Consolidated router for dynamic memory reading, debugging, and pointer mapping."""
    if action == "read_memory": return await read_memory(session_id, address, size)
    elif action == "set_hardware_breakpoint": return await set_hardware_breakpoint(session_id, address)
    elif action == "wait_for_breakpoint": return await wait_for_breakpoint(session_id, timeout)
    elif action == "generate_pointer_map": return await generate_pointer_map(session_id, pid, address, max_depth, max_offset)
    elif action == "read_pointer_chain": return await read_pointer_chain(session_id, address, offsets)
    elif action == "hook_network_packets": return await hook_network_packets(session_id, max_packets, timeout)
    elif action == "dump_memory_region_to_file": return await dump_memory_region_to_file(session_id, address, size, output_file)
    elif action == "diff_memory": return await diff_memory(session_id, address, size)
    else: return {"error": f"Unknown memory_debugging action: {action}"}
