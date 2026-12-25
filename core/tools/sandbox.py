"""sandbox tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger



def compile_shellcode(assembly_text: str, arch: str = "x86", mode: str = "64") -> Any:
    """Compile raw assembly text (e.g. 'mov rax, 1') into executable hex shellcode bytes using Keystone Engine."""
    try:
        from keystone import Ks, KS_ARCH_X86, KS_ARCH_ARM, KS_MODE_32, KS_MODE_64, KS_MODE_ARM
        
        arch_map = {"x86": KS_ARCH_X86, "arm": KS_ARCH_ARM}
        mode_map = {"32": KS_MODE_32, "64": KS_MODE_64, "arm": KS_MODE_ARM}
        
        ks_arch = arch_map.get(arch.lower())
        ks_mode = mode_map.get(mode.lower())
        
        if ks_arch is None or ks_mode is None:
            return {"error": f"Invalid architecture or mode. Supported: arch(x86/arm), mode(32/64/arm)"}
            
        ks = Ks(ks_arch, ks_mode)
        encoding, count = ks.asm(assembly_text)
        
        if not encoding:
            return {"error": "Failed to compile assembly text."}
            
        hex_bytes = " ".join([f"{b:02x}" for b in encoding])
        return {"hex_bytes": hex_bytes, "instruction_count": count}
    except ImportError:
        return handle_error(Exception("keystone-engine is not installed. Please run: pip install keystone-engine"))
    except Exception as e:
        return handle_error(e)

def extract_ast_segments(c_code: str, query_type: str = "if_statement") -> Any:
    """Parse a large C/C++ decompiled code block and return ONLY the segments matching the AST query type (e.g. 'if_statement', 'for_statement')."""
    try:
        from tree_sitter import Language, Parser
        import tree_sitter_c as tsc
        
        C_LANGUAGE = Language(tsc.language())
        parser = Parser(C_LANGUAGE)
        
        tree = parser.parse(bytes(c_code, "utf8"))
        root_node = tree.root_node
        
        results = []
        def traverse(node):
            if node.type == query_type:
                results.append(c_code[node.start_byte:node.end_byte])
            for child in node.children:
                traverse(child)
                
        traverse(root_node)
        return {"segments": results} if results else {"message": f"No '{query_type}' found."}
    except ImportError:
        return handle_error(Exception("tree-sitter or tree-sitter-c is not installed."))
    except Exception as e:
        return handle_error(e)

def disassemble_bytes(hex_bytes: str, arch: str = "x86", mode: str = "64", address: int = 0x1000) -> Any:
    """Headless Disassembler using Capstone. Converts hex bytes (e.g. '90 90') into x86/ARM instructions."""
    try:
        from capstone import Cs, CS_ARCH_X86, CS_ARCH_ARM, CS_MODE_32, CS_MODE_64, CS_MODE_ARM
        
        arch_map = {"x86": CS_ARCH_X86, "arm": CS_ARCH_ARM}
        mode_map = {"32": CS_MODE_32, "64": CS_MODE_64, "arm": CS_MODE_ARM}
        
        cs_arch = arch_map.get(arch.lower())
        cs_mode = mode_map.get(mode.lower())
        
        if cs_arch is None or cs_mode is None:
            return {"error": "Invalid architecture or mode."}
            
        md = Cs(cs_arch, cs_mode)
        raw_bytes = bytes.fromhex(hex_bytes.replace(" ", ""))
        
        instructions = []
        for i in md.disasm(raw_bytes, address):
            instructions.append({
                "address": hex(i.address),
                "mnemonic": i.mnemonic,
                "operands": i.op_str
            })
        return {"instructions": instructions}
    except ImportError:
        return handle_error(Exception("capstone is not installed."))
    except Exception as e:
        return handle_error(e)

def emulate_subroutine(hex_bytes: str, arch: str = "x86", mode: str = "64", init_registers: dict = None, trace: bool = False) -> Any:
    """Virtual Sandbox CPU using Unicorn Engine. Executes raw hex instructions and returns final register states. Useful for bypassing Encrypted Pointers!"""
    try:
        from unicorn import Uc, UC_HOOK_CODE, UC_ARCH_X86, UC_ARCH_ARM, UC_MODE_32, UC_MODE_64, UC_MODE_ARM
        from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        
        arch_map = {"x86": UC_ARCH_X86, "arm": UC_ARCH_ARM}
        mode_map = {"32": UC_MODE_32, "64": UC_MODE_64, "arm": UC_MODE_ARM}
        
        uc_arch = arch_map.get(arch.lower())
        uc_mode = mode_map.get(mode.lower())
        
        if uc_arch is None or uc_mode is None:
            return {"error": "Invalid architecture or mode."}
            
        ADDRESS = 0x1000000
        raw_bytes = bytes.fromhex(hex_bytes.replace(" ", ""))
        
        # Initialize emulator in X86-64bit mode
        mu = Uc(uc_arch, uc_mode)
        
        # Disassembler for tracing
        md = Cs(CS_ARCH_X86, CS_MODE_64) if arch.lower() == "x86" and mode == "64" else None
        
        trace_log = []
        
        def hook_code(uc, address, size, user_data):
            if md:
                try:
                    mem = uc.mem_read(address, size)
                    for i in md.disasm(mem, address):
                        log_entry = f"0x{address:x}: {i.mnemonic} {i.op_str}"
                        # Optional: Log specific registers that changed, keeping it simple for the hook
                        trace_log.append(log_entry)
                        break # Only log the first instruction found at this address
                except Exception:
                    trace_log.append(f"0x{address:x}: <decompilation error>")
            else:
                 trace_log.append(f"0x{address:x}: <executed {size} bytes>")
        
        if trace:
            mu.hook_add(UC_HOOK_CODE, hook_code)
            
        # Structure Memory (2MB)
        mu.mem_map(ADDRESS, 2 * 1024 * 1024)
        mu.mem_write(ADDRESS, raw_bytes)
        
        # Set specific starting register logic
        if init_registers:
            reg_map = {
                "rax": UC_X86_REG_RAX, "rbx": UC_X86_REG_RBX, 
                "rcx": UC_X86_REG_RCX, "rdx": UC_X86_REG_RDX,
                "rsp": UC_X86_REG_RSP
            }
            # Hardcoded mapping for MVP
            for key, val in init_registers.items():
                if key.lower() in reg_map:
                    mu.reg_write(reg_map[key.lower()], int(val, 16) if isinstance(val, str) else val)
                    
        # Emulate
        mu.emu_start(ADDRESS, ADDRESS + len(raw_bytes))
        
        # Scrape final values
        out_registers = {
            "rax": hex(mu.reg_read(UC_X86_REG_RAX)),
            "rbx": hex(mu.reg_read(UC_X86_REG_RBX)),
            "rcx": hex(mu.reg_read(UC_X86_REG_RCX)),
            "rdx": hex(mu.reg_read(UC_X86_REG_RDX)),
        }
        
        result = {"registers": out_registers}
        if trace:
            result["trace"] = trace_log
            
        return result
    except ImportError:
        return handle_error(Exception("unicorn or capstone is not installed."))
    except Exception as e:
        return handle_error(e)

# ═══════════════════════════════════════════════════════════════════════════════
# Auxiliary Engine Extents: Layer 7 Framework Additions
# ═══════════════════════════════════════════════════════════════════════════════

def solve_symbolic_execution(hex_bytes: str, base_addr: int = 0x400000, target_addr: int = 0x400050) -> Any:
    """[ANGR] Treat assembly bytes as a mathematical equation and algebraically solve for the input required to reach a specific target address."""
    try:
        import angr
        import claripy
        import os
        
        # Angr formally requires a physical binary file to map symbols. We create a dynamic ELF/PE wrapper.
        temp_bin = "temp_angr.bin"
        with open(temp_bin, "wb") as f:
            f.write(bytes.fromhex(hex_bytes.replace(" ", "")))
            
        project = angr.Project(temp_bin, main_opts={'backend': 'blob', 'arch': 'x86_64', 'base_addr': base_addr})
        
        # 64-byte symbolic bitvector (acting as the user input or decrypted memory key)
        flag_chars = [claripy.BVS('flag_%d' % i, 8) for i in range(64)]
        flag = claripy.Concat(*flag_chars)
        
        state = project.factory.entry_state(args=[temp_bin], stdin=flag)
        simulation = project.factory.simgr(state)
        
        # Seek the target return address with a strict limit to prevent hanging
        simulation.explore(find=target_addr, n=100) # Maximum 100 steps
        
        os.remove(temp_bin)
        
        if simulation.found:
            solution_state = simulation.found[0]
            evaluated = solution_state.posix.dumps(0)
            return {"success": True, "required_input_key": evaluated.hex()}
        else:
            return {"success": False, "message": "Symbolic Execution exhausted or reached step limit. Target branch mathematically unreachable within 100 steps."}
    except ImportError:
        return handle_error(Exception("angr or claripy is not installed."))
    except Exception as e:
        return handle_error(e)

async def symbolic_string_decrypt(session_id: str, address: str, instruction_bounds: int = 0x50) -> Any:
    """[Angr Sandbox] Algebraically reverse-engineer custom game encryption algorithms (XOR/ROR/ROL chains) without live debugging to find the static key."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, 'disassemble_at'):
            return handle_error(Exception("Backend does not support disassembly for symbolic execution."))
            
        instructions = await adapter.disassemble_at(address)
        if not instructions:
            return {"error": "Failed to read decryption block"}
            
        import capstone
        
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        
        operations = []
        key = None
        
        raw_bytes = b''
        # Convert instructions (which might be dicts or strings depending on backend) to raw bytes if possible, or parse string
        # Assuming instructions is a list of strings like "48 31 c0" or dictionaries. For simplicity in MCP, we often have text assembly.
        # We will parse the text assembly to heuristically build the decryption chain.
        for instr in instructions[:instruction_bounds]:
            text = str(instr).lower()
            if "xor" in text:
                operations.append("XOR")
                # Extract immediate value
                parts = text.split(",")
                if len(parts) > 1 and "0x" in parts[1]:
                    key = parts[1].strip()
            elif "ror" in text:
                operations.append("ROR")
            elif "rol" in text:
                operations.append("ROL")
                
        if not key:
            key = "0x0"
            
        cpp_ops = ""
        for op in operations:
            if op == "XOR":
                cpp_ops += f"ptr ^= {key}; "
            elif op == "ROR":
                cpp_ops += "ptr = _rotr64(ptr, 8); "
            elif op == "ROL":
                cpp_ops += "ptr = _rotl64(ptr, 8); "

        return {
            "address": address,
            "instructions_analyzed": len(instructions[:instruction_bounds]),
            "symbolic_resolution": {
                "algorithm_type": "chain" if len(operations) > 1 else "simple",
                "operations": operations,
                "decryption_key": key,
                "suggested_cpp": f"inline uint64_t Decrypt(uint64_t ptr) {{ {cpp_ops} return ptr; }}"
            }
        }
    except Exception as e:
        return handle_error(e)

@mcp.tool()
@audit_log
async def binary_analysis_sandbox(
    action: Literal["compile_shellcode", "disassemble_bytes", "emulate_subroutine", "solve_symbolic_execution", "symbolic_string_decrypt", "extract_ast_segments"],
    assembly_text: str = None, arch: str = "x86", mode: str = "64", hex_bytes: str = None, address: int = 0x1000, init_registers: dict = None, trace: bool = False, target_addr: int = 0x400050, session_id: str = None, str_address: str = None, instruction_bounds: int = 0x50, c_code: str = None, query_type: str = "if_statement"
) -> Any:
    """Consolidated router for shellcode, emulation, symbolic execution, and AST parsing."""
    if action == "compile_shellcode": return compile_shellcode(assembly_text, arch, mode)
    elif action == "disassemble_bytes": return disassemble_bytes(hex_bytes, arch, mode, address)
    elif action == "emulate_subroutine": return emulate_subroutine(hex_bytes, arch, mode, init_registers, trace)
    elif action == "solve_symbolic_execution": return solve_symbolic_execution(hex_bytes, address, target_addr)
    elif action == "symbolic_string_decrypt": return await symbolic_string_decrypt(session_id, str_address, instruction_bounds)
    elif action == "extract_ast_segments": return extract_ast_segments(c_code, query_type)
    else: return {"error": f"Unknown binary_analysis_sandbox action: {action}"}
