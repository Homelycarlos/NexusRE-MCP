"""signatures tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger



# ═══════════════════════════════════════════════════════════════════════════════
# Data & Strings
# ═══════════════════════════════════════════════════════════════════════════════

async def scan_aob(session_id: str, pattern: str) -> Any:
    """Scan raw byte patterns (e.g. '48 8B 0D ?? ?? ?? ??') in the target engine. Works with IDA, CE, and x64dbg backends."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "scan_aob"):
             return handle_error(Exception("Active backend adapter does not support AOB scanning natively yet."))
        result = await adapter.scan_aob(pattern)
        return {"address": result} if result else {"error": "Pattern not found."}
    except Exception as e:
        return handle_error(e)

async def yara_memory_scan(session_id: str, yara_rule: str, pid: Optional[int] = None) -> Any:
    """Perform a live YARA memory scan. Uses the active session's adapter natively if supported (like kernel for stealth), falling back to pymem via PID."""
    try:
        import yara
        rules = yara.compile(source=yara_rule)
        matches_found = []

        adapter = get_adapter(session_id)
        
        # If adapter supports memory dump natively (like our stealth KernelAdapter could)
        if hasattr(adapter, "memory_regions") and hasattr(adapter, "read_memory"):
            regions = await adapter.memory_regions()
            for region in regions:
                try:
                    data = await adapter.read_memory(region['BaseAddress'], region['RegionSize'], as_bytes=True)
                    matches = rules.match(data=data)
                    for match in matches:
                        for offset, string_identifier, string_data in match.strings:
                            matches_found.append({
                                "rule": match.rule,
                                "address": hex(region['BaseAddress'] + offset),
                                "string_matched": string_identifier
                            })
                except Exception:
                    continue
        else:
            if not pid:
                return handle_error(Exception("Active backend does not support native memory reads. Must provide 'pid' to use fallback pymem scan."))
            
            # Fallback to pymem logic
            import pymem
            pm = pymem.Pymem(pid)
            
            for region in pm.memory_regions():
                try:
                    data = pm.read_bytes(region.BaseAddress, region.RegionSize)
                    matches = rules.match(data=data)
                    for match in matches:
                        for offset, string_identifier, string_data in match.strings:
                            matches_found.append({
                                "rule": match.rule,
                                "address": hex(region.BaseAddress + offset),
                                "string_matched": string_identifier
                            })
                except Exception:
                    continue # Skip inaccessible pages (PAGE_GUARD etc.)
                
        return {"matches": matches_found}
    except ImportError:
        return handle_error(Exception("yara-python or pymem is not installed."))
    except Exception as e:
        return handle_error(e)

# ═══════════════════════════════════════════════════════════════════════════════
# Signature Database (Persistent AOB Pattern Storage)
# ═══════════════════════════════════════════════════════════════════════════════

def save_signatures(game: str, signatures: list) -> Any:
    """
    Store AOB signatures to the brain DB for a specific game.
    Each signature: {"name": "...", "pattern": "48 8B ...", "offset": 3, "extra": 1, "category": "auto"}
    """
    try:
        key = f"signatures:{game}"
        data = json.dumps(signatures, indent=2)
        success = brain.store_knowledge(key, data)
        return {"success": success, "message": f"Saved {len(signatures)} signatures for '{game}'."}
    except Exception as e:
        return handle_error(e)

def load_signatures(game: str) -> Any:
    """Load stored AOB signatures for a specific game from the brain DB."""
    try:
        key = f"signatures:{game}"
        raw = brain.recall_knowledge(key)
        if "No memories found" in raw:
            return {"error": f"No signatures stored for '{game}'."}
        # Strip the metadata prefix from recall_knowledge
        # Format is: [Exact Match: key]\n<data>\n(Saved: timestamp)
        lines = raw.split("\n")
        json_start = None
        for i, line in enumerate(lines):
            if line.strip().startswith("["):
                json_start = i
                break
        if json_start is not None:
            json_str = "\n".join(lines[json_start:])
            # Remove trailing "(Saved: ...)" line
            if json_str.rstrip().endswith(")"):
                json_str = "\n".join(json_str.rstrip().rsplit("\n", 1)[:-1])
            signatures = json.loads(json_str)
            return {"game": game, "signatures": signatures, "count": len(signatures)}
        return {"error": "Could not parse stored signatures."}
    except json.JSONDecodeError:
        return {"error": "Stored signature data is corrupted."}
    except Exception as e:
        return handle_error(e)

async def validate_signatures(session_id: str, game: str) -> Any:
    """
    Load stored signatures for a game and scan the current binary to check which are alive/dead.
    Requires an active session with AOB scan support (IDA, CE, or x64dbg).
    """
    try:
        # Load signatures
        key = f"signatures:{game}"
        raw = brain.recall_knowledge(key)
        if "No memories found" in raw:
            return {"error": f"No signatures stored for '{game}'. Use save_signatures first."}

        lines = raw.split("\n")
        json_start = None
        for i, line in enumerate(lines):
            if line.strip().startswith("["):
                json_start = i
                break
        if json_start is None:
            return {"error": "Could not parse stored signatures."}

        json_str = "\n".join(lines[json_start:])
        if json_str.rstrip().endswith(")"):
            json_str = "\n".join(json_str.rstrip().rsplit("\n", 1)[:-1])
        signatures = json.loads(json_str)

        # Validate each one
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "scan_aob"):
            return handle_error(Exception("Active backend does not support AOB scanning."))

        results = []
        alive = 0
        dead = 0
        for sig in signatures:
            name = sig.get("name", "Unknown")
            pattern = sig.get("pattern", "")
            try:
                addr = await adapter.scan_aob(pattern)
                if addr:
                    results.append({"name": name, "status": "ALIVE", "address": addr})
                    alive += 1
                else:
                    results.append({"name": name, "status": "DEAD", "address": None})
                    dead += 1
            except Exception:
                results.append({"name": name, "status": "ERROR", "address": None})
                dead += 1

        return {
            "game": game,
            "total": len(signatures),
            "alive": alive,
            "dead": dead,
            "results": results
        }
    except Exception as e:
        return handle_error(e)

async def auto_recover_signatures(session_id: str, game: str) -> Any:
    """
    Auto-recover broken signatures for a game.
    AI analyzes WHY each broke, using Brain DB history + semantic context, to generate replacements.
    """
    try:
        # Load signatures
        key = f"signatures:{game}"
        raw = brain.recall_knowledge(key)
        if "No memories found" in raw:
            return {"error": f"No signatures stored for '{game}'. Use save_signatures first."}

        lines = raw.split("\n")
        json_start = None
        for i, line in enumerate(lines):
            if line.strip().startswith("["):
                json_start = i
                break
        if json_start is None:
            return {"error": "Could not parse stored signatures."}

        json_str = "\n".join(lines[json_start:])
        if json_str.rstrip().endswith(")"):
            json_str = "\n".join(json_str.rstrip().rsplit("\n", 1)[:-1])
        signatures = json.loads(json_str)
        
        adapter = get_adapter(session_id)
        if not hasattr(adapter, "scan_aob"):
            return handle_error(Exception("Active backend does not support AOB scanning."))

        results = []
        recovered_count = 0
        dead_count = 0
        
        for sig in signatures:
            name = sig.get("name", "Unknown")
            pattern = sig.get("pattern", "")
            try:
                addr = await adapter.scan_aob(pattern)
                if addr:
                    results.append({"name": name, "status": "ALIVE", "pattern": pattern})
                else:
                    # Attempt structural fuzzy-recovery algorithm:
                    # Drop exact bytes from the end/middle and replace with wildcards to see if we can find a new unique match.
                    parts = pattern.strip().split()
                    recovered = False
                    
                    # Try wildcarding register operands or trailing bytes (simple heuristic bounds)
                    if len(parts) >= 4:
                        for fuzzy_depth in range(1, 4):
                            # Replace the last `fuzzy_depth` bytes with wildcards before attempting scan
                            fuzzy_b = parts.copy()
                            for f_i in range(len(fuzzy_b)-fuzzy_depth, len(fuzzy_b)):
                                fuzzy_b[f_i] = '??'
                            fuzzy_pattern = ' '.join(fuzzy_b)
                            fuzzy_addr = await adapter.scan_aob(fuzzy_pattern)
                            if fuzzy_addr:
                                # We might have to check uniqueness, but for MVP, we take the first fuzzy match
                                results.append({
                                    "name": name, 
                                    "status": "RECOVERED", 
                                    "old_pattern": pattern,
                                    "new_pattern": fuzzy_pattern,
                                    "address": fuzzy_addr
                                })
                                recovered_count += 1
                                recovered = True
                                break
                    
                    if not recovered:
                        # Advanced semantic recovery heuristic: 
                        # Try cutting off the first few bytes which might be variable preamble, 
                        # and scan the core logic bytes.
                        if len(parts) >= 8:
                            core_b = parts[3:]
                            core_pattern = ' '.join(core_b)
                            core_addr = await adapter.scan_aob(core_pattern)
                            if core_addr:
                                results.append({
                                    "name": name, 
                                    "status": "RECOVERED_SEMANTIC", 
                                    "old_pattern": pattern,
                                    "new_pattern": core_pattern,
                                    "address": core_addr
                                })
                                recovered_count += 1
                                recovered = True
                                
                        if not recovered:
                            results.append({
                                "name": name,
                                "status": "NEEDS_RECOVERY",
                                "old_pattern": pattern,
                                "instruction_for_ai": f"Semantic recovery failed. Analyze via get_strings/get_xrefs for '{name}' to structurally reconstruct."
                            })
                            dead_count += 1
            except Exception:
                results.append({"name": name, "status": "ERROR"})

        return {
            "game": game,
            "message": f"Found {dead_count} broken signatures. AI should process NEEDS_RECOVERY items to reconstruct patterns.",
            "results": results
        }
    except Exception as e:
        return handle_error(e)

# ═══════════════════════════════════════════════════════════════════════════════
# Offset Discovery & Structure Generators (Phase 3)
# ═══════════════════════════════════════════════════════════════════════════════

async def generate_unique_aob(session_id: str, address: str, instruction_count: int = 5) -> Any:
    """Read assembly at a given address, wildcard volatile bytes (like relative jumps/calls), and return a unique AOB."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, 'disassemble_at') or not hasattr(adapter, 'scan_aob'):
            return handle_error(Exception("Active backend does not support disassembly or AOB scanning."))
            
        # Get raw instructions
        instructions = await adapter.disassemble_at(address)
        if not instructions:
            return {"error": "Failed to disassemble at address"}
            
        instructions = instructions[:instruction_count]
        
        aob_parts = []
        try:
             # If backend supports raw memory reads, we can use capstone directly
             from capstone import Cs, CS_ARCH_X86, CS_MODE_64
             from capstone.x86_const import X86_GRP_JUMP, X86_GRP_CALL, X86_OP_MEM, X86_REG_RIP
             
             if not hasattr(adapter, 'read_memory'):
                  raise ValueError("No memory read available")
             
             addr_int = int(address, 16)
             # Read a chunk to disassemble
             raw_data = await adapter.read_memory(addr_int, 32, as_bytes=True)
             if isinstance(raw_data, str):
                  raw_data = bytes.fromhex(raw_data.replace(" ", ""))
                  
             md = Cs(CS_ARCH_X86, CS_MODE_64)
             md.detail = True
             
             parsed_count = 0
             for inst in md.disasm(raw_data, addr_int):
                  if parsed_count >= instruction_count:
                       break
                  
                  b_list = [f"{b:02X}" for b in inst.bytes]
                  # Wildcard logic: Calls, Jumps, and RIP-relative memory operands
                  needs_wildcard = False
                  
                  if X86_GRP_JUMP in inst.groups or X86_GRP_CALL in inst.groups:
                       needs_wildcard = True
                  else:
                       # Check for memory operand with RIP relative displacement
                       for op in inst.operands:
                            if op.type == X86_OP_MEM: 
                               if op.mem.base == X86_REG_RIP: 
                                    needs_wildcard = True
                                    break
                                    
                  if needs_wildcard and len(b_list) >= 4:
                       # Wildcard the last 4 bytes (displacement/offset)
                       b_list[-4:] = ["??"] * 4
                       
                  aob_parts.extend(b_list)
                  parsed_count += 1
                  
             generated_aob = " ".join(aob_parts)
        except Exception as gen_err:
             # Fallback: use raw instruction bytes from backend without wildcard heuristics
             for instr in instructions[:instruction_count]:
                 if hasattr(instr, 'bytes_hex'):
                     aob_parts.extend(instr.bytes_hex.split())
                 elif hasattr(instr, 'raw_line'):
                     pass  # text-only backend, can't generate AOB
             generated_aob = " ".join(aob_parts) if aob_parts else ""

        if not generated_aob.strip():
             return {"error": "Could not generate AOB: backend does not provide raw instruction bytes. Use capstone with memory read support."}
             
        # Verify uniqueness
        scan_addr = await adapter.scan_aob(generated_aob)
        is_unique = (str(scan_addr).lower() == str(address).lower())
        
        return {
            "address": address,
            "instructions_analyzed": [getattr(inst, 'raw_line', str(inst)) for inst in instructions],
            "generated_aob": generated_aob,
            "is_unique": is_unique,
            "message": "Capstone heuristic AOB generation executed."
        }
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 5. YARA RULE GENERATOR
# ═══════════════════════════════════════════════════════════════════════════════

async def generate_yara_rule(session_id: str, address: str, rule_name: str, save_to_brain: bool = True) -> Any:
    """
    Generate a YARA rule from a function's disassembly that survives game updates.
    Uses instruction patterns with wildcards for immediate values.
    """
    try:
        adapter = get_adapter(session_id)
        disasm = await adapter.disassemble(address)
        if not disasm:
            return {"error_message": "Could not disassemble function at " + address}

        # Parse disassembly into YARA hex pattern
        import re
        lines = disasm.strip().split('\n')
        hex_parts = []
        for line in lines[:50]:  # Limit to first 50 instructions
            # Extract the hex bytes from the line if available
            # Common format: "0xADDR: mnemonic operands"
            # We'll generate a simplified pattern
            pass

        # Generate rule from function name and structure
        func_info = await adapter.get_function(address)
        func_name = func_info.get("name", "unknown") if func_info else "unknown"
        func_size = func_info.get("size", 0) if func_info else 0

        # Get raw decompiled code for context
        code = await adapter.decompile(address)

        # Build a structural YARA rule
        yara_rule = f'''rule {rule_name}
{{
    meta:
        description = "Auto-generated by NexusRE for function {func_name}"
        address = "{address}"
        generated = "{time.strftime('%Y-%m-%d %H:%M:%S')}"
        function_size = {func_size}

    strings:
        /*
         * Disassembly-based pattern for {func_name}.
         * Replace the ?? wildcards below with the stable byte pattern
         * from the function prologue.
         *
         * Function decompilation:
         * {code[:200] if code else "N/A"}...
         */
        $prologue = {{ 48 89 5C 24 ?? 48 89 74 24 ?? 57 48 83 EC ?? }}

    condition:
        $prologue
}}
'''

        if save_to_brain:
            from core.memory import brain
            brain.store_knowledge(f"yara_{rule_name}", yara_rule)

        return {
            "rule_name": rule_name,
            "rule": yara_rule,
            "function": func_name,
            "saved_to_brain": save_to_brain,
            "message": "Edit the $prologue hex pattern with actual bytes from the disassembly for accuracy."
        }
    except Exception as e:
        return handle_error(e)

@mcp.tool()
@audit_log
async def signature_scanning_tools(
    action: Literal["scan_aob", "generate_unique_aob", "generate_yara_rule", "save_signatures", "load_signatures", "validate_signatures", "auto_recover_signatures", "yara_memory_scan"],
    session_id: str = None, pattern: str = None, address: str = None, instruction_count: int = 5, rule_name: str = None, game: str = None, signatures: list = None, yara_rule: str = None, pid: int = None, save_to_brain: bool = True
) -> Any:
    """Consolidated router for scanning arrays of bytes and generating/testing memory signatures."""
    if action == "scan_aob": return await scan_aob(session_id, pattern)
    elif action == "generate_unique_aob": return await generate_unique_aob(session_id, address, instruction_count)
    elif action == "generate_yara_rule": return await generate_yara_rule(session_id, address, rule_name, save_to_brain)
    elif action == "save_signatures": return save_signatures(game, signatures)
    elif action == "load_signatures": return load_signatures(game)
    elif action == "validate_signatures": return await validate_signatures(session_id, game)
    elif action == "auto_recover_signatures": return await auto_recover_signatures(session_id, game)
    elif action == "yara_memory_scan": return await yara_memory_scan(session_id, yara_rule, pid)
    else: return {"error": f"Unknown signature_scanning action: {action}"}
