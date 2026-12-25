"""export_sync tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger



async def save_binary(session_id: str, output_path: str) -> Any:
    """Recompile/Save the patched binary back to the file system to keep changes."""
    try:
        adapter = get_adapter(session_id)
        success = await adapter.save_binary(output_path)
        return {"success": success}
    except Exception as e:
        return handle_error(e)

def sync_offsets_to_github(repo_name: str, github_token: str, offsets: dict, file_path: str = "offsets.json") -> Any:
    """Automatically commit offset dictionaries to a GitHub repository directly from the MCP Server."""
    try:
        from github import Github
        g = Github(github_token)
        repo = g.get_repo(repo_name)
        
        content = json.dumps(offsets, indent=4)
        try:
            file = repo.get_contents(file_path)
            repo.update_file(file.path, "ci(bot): Auto-Sync Offsets via AI", content, file.sha)
            return {"success": True, "message": "Overrides updated existing file."}
        except Exception:
            repo.create_file(file_path, "ci(bot): Auto-Sync Offsets via AI", content)
            return {"success": True, "message": "Created new offsets file."}
    except ImportError:
        return handle_error(Exception("PyGithub is not installed."))
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 2. CROSS-TOOL SYNC (IDA ↔ Ghidra)
# ═══════════════════════════════════════════════════════════════════════════════

async def sync_symbols(source_session_id: str, target_session_id: str, limit: int = 500, source_base: str = None, target_base: str = None) -> Any:
    """
    Sync renamed symbols and comments from one session to another.
    Typically used to sync IDA ↔ Ghidra when the same binary is open in both.
    Reads all named functions from the source and applies renames in the target.
    Can apply a base address offset if `source_base` and `target_base` are provided (e.g. '0x140000000').
    """
    try:
        source = get_adapter(source_session_id)
        target = get_adapter(target_session_id)

        # Calculate base offset if provided
        offset = 0
        if source_base and target_base:
            try:
                s_base = int(source_base, 16) if source_base.startswith('0x') else int(source_base)
                t_base = int(target_base, 16) if target_base.startswith('0x') else int(target_base)
                offset = t_base - s_base
            except ValueError:
                return handle_error(Exception("Invalid base address format. Use hex (e.g., 0x140000000) or integer."))

        # Get all functions from source
        source_funcs = await source.list_functions(offset=0, limit=limit)
        if not source_funcs:
            return {"synced": 0, "error_message": "No functions found in source"}

        synced = 0
        skipped = 0
        errors = 0

        for func in source_funcs:
            name = func.get("name", "")
            address = func.get("address", "")
            # Skip auto-generated names
            if not name or name.startswith("FUN_") or name.startswith("sub_"):
                skipped += 1
                continue
            
            try:
                target_address = address
                if offset != 0 and address:
                    addr_val = int(address, 16) if address.startswith('0x') else int(address)
                    new_addr_val = addr_val + offset
                    target_address = hex(new_addr_val)
                    
                success = await target.rename_symbol(target_address, name)
                if success:
                    synced += 1
                    from core.diff_engine import diff_engine
                    diff_engine.record(target_session_id, "sync_rename", target_address,
                                       f"from:{source_session_id}", name)
                else:
                    skipped += 1
            except Exception:
                errors += 1

        return {
            "synced": synced,
            "skipped": skipped,
            "errors": errors,
            "message": f"Synced {synced} symbols from {source_session_id} -> {target_session_id}" + (f" (offset: {hex(offset)})" if offset else "")
        }
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 4. AUTO-OFFSET HEALER
# ═══════════════════════════════════════════════════════════════════════════════

async def heal_offsets(session_id: str, game_name: str, version: str, offsets_header_path: str) -> Any:
    """
    Auto-heal a cheat's offsets.h when a game updates.
    Reads stored AOB signatures from the brain DB, scans the new binary,
    and patches the header file with the new addresses.

    Usage: heal_offsets("auto", "fortnite", "v40.11", "C:/path/to/offsets.h")
    """
    try:
        from core.memory import brain
        adapter = get_adapter(session_id)

        # Read the existing offsets.h
        with open(offsets_header_path, 'r') as f:
            header_content = f.read()

        # Load stored signatures from brain DB
        sigs = brain.recall_knowledge(f"{game_name}_signatures")
        if "No memories found" in sigs:
            return {
                "success": False,
                "error_message": f"No stored signatures for '{game_name}'. "
                                 "Use store_knowledge to save AOB patterns first. "
                                 "Format: {game_name}_signatures with JSON like "
                                 '{"offset_name": "48 8B 05 ?? ?? ?? ??", ...}'
            }

        # Parse the signatures JSON from the knowledge entry
        import re
        # Try to extract JSON from the knowledge entry
        json_match = re.search(r'\{[^}]+\}', sigs)
        if not json_match:
            return {"success": False, "error_message": "Could not parse signatures from brain DB. Store as JSON."}

        sig_map = json.loads(json_match.group())
        results = {}
        patched_lines = header_content.split('\n')

        for offset_name, pattern in sig_map.items():
            # Scan for the pattern
            try:
                found_addr = await adapter.scan_aob(pattern)
                if found_addr:
                    results[offset_name] = {"pattern": pattern, "address": found_addr, "status": "found"}
                    # Try to patch the header line
                    for i, line in enumerate(patched_lines):
                        if offset_name in line and ('0x' in line or '0X' in line):
                            # Replace the old address with the new one
                            patched_lines[i] = re.sub(
                                r'0x[0-9a-fA-F]+',
                                found_addr,
                                line,
                                count=1
                            )
                            break
                else:
                    results[offset_name] = {"pattern": pattern, "address": None, "status": "not_found"}
            except Exception as ex:
                results[offset_name] = {"pattern": pattern, "address": None, "status": f"error: {ex}"}

        # Write patched header
        new_content = '\n'.join(patched_lines)
        with open(offsets_header_path, 'w') as f:
            f.write(new_content)

        found = sum(1 for r in results.values() if r["status"] == "found")
        total = len(results)

        # Store the version info
        brain.store_knowledge(f"{game_name}_last_healed", f"Version: {version}, Found: {found}/{total}")

        return {
            "success": True,
            "game": game_name,
            "version": version,
            "found": found,
            "total": total,
            "results": results,
            "header_patched": offsets_header_path
        }
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 6. GHIDRA ↔ IDA SYMBOL EXPORT
# ═══════════════════════════════════════════════════════════════════════════════

async def export_symbols_as_idc(session_id: str, output_path: str = "", limit: int = 1000) -> Any:
    """
    Export all named symbols from the current session as an IDC script
    that can be imported into IDA Pro (File -> Script File).
    """
    try:
        adapter = get_adapter(session_id)
        funcs = await adapter.list_functions(offset=0, limit=limit)
        funcs = [f.model_dump() for f in funcs]
        if not funcs:
            return {"error_message": "No functions found"}

        lines = [
            '#include <idc.idc>',
            '',
            'static main() {',
        ]

        exported = 0
        for func in funcs:
            name = func.get("name", "")
            address = func.get("address", "")
            if not name or name.startswith("FUN_") or name.startswith("sub_"):
                continue
            lines.append(f'    MakeName({address}, "{name}");')
            exported += 1

        lines.append('}')
        lines.append('')

        idc_content = '\n'.join(lines)

        if output_path:
            with open(output_path, 'w') as f:
                f.write(idc_content)
            return {"success": True, "exported": exported, "path": output_path}
        else:
            return {"success": True, "exported": exported, "idc_script": idc_content}
    except Exception as e:
        return handle_error(e)


async def export_symbols_as_ghidra_script(session_id: str, output_path: str = "", limit: int = 1000) -> Any:
    """
    Export all named symbols from the current session as a Ghidra Python script.
    Run it in Ghidra's Script Manager to apply the names.
    """
    try:
        adapter = get_adapter(session_id)
        funcs = await adapter.list_functions(offset=0, limit=limit)
        funcs = [f.model_dump() for f in funcs]
        if not funcs:
            return {"error_message": "No functions found"}

        lines = [
            '# NexusRE Symbol Import Script for Ghidra',
            '# Run via Script Manager or File -> Script',
            'from ghidra.program.model.symbol import SourceType',
            '',
            'prog = currentProgram',
            'fm = prog.getFunctionManager()',
            'txn = prog.startTransaction("NexusRE: Import Symbols")',
            'try:',
        ]

        exported = 0
        for func in funcs:
            name = func.get("name", "")
            address = func.get("address", "")
            if not name or name.startswith("FUN_") or name.startswith("sub_"):
                continue
            lines.append(f'    addr = prog.getAddressFactory().getAddress("{address}")')
            lines.append(f'    f = fm.getFunctionAt(addr)')
            lines.append(f'    if f: f.setName("{name}", SourceType.USER_DEFINED)')
            exported += 1

        lines.append('    prog.endTransaction(txn, True)')
        lines.append('    print("Imported %d symbols" % ' + str(exported) + ')')
        lines.append('except:')
        lines.append('    prog.endTransaction(txn, False)')
        lines.append('    raise')
        lines.append('')

        script_content = '\n'.join(lines)

        if output_path:
            with open(output_path, 'w') as f:
                f.write(script_content)
            return {"success": True, "exported": exported, "path": output_path}
        else:
            return {"success": True, "exported": exported, "ghidra_script": script_content}
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 7. BINARY DIFFING
# ═══════════════════════════════════════════════════════════════════════════════

async def diff_binaries(session_id_old: str, session_id_new: str, limit: int = 500) -> Any:
    """
    Compare functions between two binaries (e.g., old vs new game version).
    Reports: new functions, removed functions, renamed functions, and size changes.
    Both sessions must be initialized with their respective binaries.
    """
    try:
        old_adapter = get_adapter(session_id_old)
        new_adapter = get_adapter(session_id_new)

        old_funcs = await old_adapter.list_functions(offset=0, limit=limit)
        new_funcs = await new_adapter.list_functions(offset=0, limit=limit)
        old_funcs = [f.model_dump() for f in old_funcs]
        new_funcs = [f.model_dump() for f in new_funcs]

        old_by_name = {f["name"]: f for f in old_funcs}
        new_by_name = {f["name"]: f for f in new_funcs}
        old_by_addr = {f["address"]: f for f in old_funcs}
        new_by_addr = {f["address"]: f for f in new_funcs}

        old_names = set(old_by_name.keys())
        new_names = set(new_by_name.keys())

        added = new_names - old_names
        removed = old_names - new_names
        common = old_names & new_names

        size_changed = []
        for name in common:
            old_size = old_by_name[name].get("size", 0)
            new_size = new_by_name[name].get("size", 0)
            if old_size != new_size:
                size_changed.append({
                    "name": name,
                    "old_size": old_size,
                    "new_size": new_size,
                    "delta": new_size - old_size
                })

        # Check for address-relocated functions (same address, different name)
        relocated = []
        for addr in set(old_by_addr.keys()) & set(new_by_addr.keys()):
            old_name = old_by_addr[addr].get("name", "")
            new_name = new_by_addr[addr].get("name", "")
            if old_name != new_name and old_name and new_name:
                relocated.append({
                    "address": addr,
                    "old_name": old_name,
                    "new_name": new_name
                })

        return {
            "added_functions": sorted(list(added))[:100],
            "removed_functions": sorted(list(removed))[:100],
            "size_changed": sorted(size_changed, key=lambda x: abs(x["delta"]), reverse=True)[:50],
            "relocated": relocated[:50],
            "summary": {
                "added": len(added),
                "removed": len(removed),
                "size_changed": len(size_changed),
                "relocated": len(relocated),
                "unchanged": len(common) - len(size_changed)
            }
        }
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 8. CONTROL FLOW GRAPH EXPORT
# ═══════════════════════════════════════════════════════════════════════════════

async def export_cfg(session_id: str, address: str, format: str = "mermaid") -> Any:
    """
    Export a function's control flow graph as a Mermaid or DOT diagram.
    The AI can visualize branching logic, loops, and conditional paths.
    Formats: 'mermaid' (default) or 'dot' (Graphviz)
    """
    try:
        adapter = get_adapter(session_id)
        disasm = await adapter.disassemble(address)
        if not disasm:
            return {"error_message": "Could not disassemble function at " + address}

        # Parse disassembly into basic blocks
        import re
        lines = disasm.strip().split('\n')
        blocks = []
        current_block = {"id": "entry", "instructions": [], "start_addr": ""}

        for line in lines:
            line = line.strip()
            if not line:
                continue
            # Extract address and instruction
            parts = line.split(':', 1)
            if len(parts) < 2:
                continue
            addr = parts[0].strip()
            instr = parts[1].strip()

            if not current_block["start_addr"]:
                current_block["start_addr"] = addr

            current_block["instructions"].append(instr)

            # Block-ending instructions
            lower = instr.lower()
            if any(lower.startswith(x) for x in ['j', 'ret', 'call', 'loop', 'int']):
                if lower.startswith('ret') or lower.startswith('int'):
                    current_block["type"] = "exit"
                elif lower.startswith('j') and not lower.startswith('jmp'):
                    current_block["type"] = "branch"
                elif lower.startswith('jmp'):
                    current_block["type"] = "jump"
                else:
                    current_block["type"] = "call"

                blocks.append(current_block)
                current_block = {"id": f"bb_{len(blocks)}", "instructions": [], "start_addr": ""}

        if current_block["instructions"]:
            current_block["type"] = "exit"
            blocks.append(current_block)

        # Generate diagram
        if format == "mermaid":
            diagram = "graph TD\n"
            for i, block in enumerate(blocks):
                label = block["start_addr"] + ": " + block["instructions"][0] if block["instructions"] else "empty"
                # Truncate long labels
                if len(label) > 40:
                    label = label[:40] + "..."
                safe_label = label.replace('"', "'")
                diagram += f'    B{i}["{safe_label}"]\n'

            for i, block in enumerate(blocks):
                if i + 1 < len(blocks):
                    if block.get("type") == "branch":
                        diagram += f'    B{i} -->|"true"| B{i+1}\n'
                        # Branch target (approximate — next block after fallthrough)
                        if i + 2 < len(blocks):
                            diagram += f'    B{i} -->|"false"| B{i+2}\n'
                    elif block.get("type") != "exit":
                        diagram += f'    B{i} --> B{i+1}\n'

        elif format == "dot":
            diagram = "digraph CFG {\n"
            diagram += "    node [shape=box, fontname=Courier];\n"
            for i, block in enumerate(blocks):
                label = "\\n".join(block["instructions"][:5])
                safe_label = label.replace('"', '\\"')
                diagram += f'    B{i} [label="{safe_label}"];\n'
            for i, block in enumerate(blocks):
                if i + 1 < len(blocks) and block.get("type") != "exit":
                    diagram += f'    B{i} -> B{i+1};\n'
            diagram += "}\n"
        else:
            return {"error_message": f"Unknown format: {format}. Use 'mermaid' or 'dot'"}

        return {
            "diagram": diagram,
            "format": format,
            "blocks": len(blocks),
            "instructions": sum(len(b["instructions"]) for b in blocks)
        }
    except Exception as e:
        return handle_error(e)

@mcp.tool()
@audit_log
async def export_sync_tools(
    action: Literal["export_symbols_as_idc", "export_symbols_as_ghidra_script", "export_cfg", "sync_offsets_to_github", "sync_symbols", "heal_offsets", "diff_binaries", "save_binary"],
    session_id: str = None, output_path: str = "", limit: int = 1000, address: str = None, format: str = "mermaid", repo_name: str = None, github_token: str = None, offsets: dict = None, file_path: str = "offsets.json", source_session_id: str = None, target_session_id: str = None, game_name: str = None, version: str = None, offsets_header_path: str = None, session_id_old: str = None, session_id_new: str = None
) -> Any:
    """Consolidated router for syncing to Github, generating scripts, and diffing binaries."""
    if action == "export_symbols_as_idc": return await export_symbols_as_idc(session_id, output_path, limit)
    elif action == "export_symbols_as_ghidra_script": return await export_symbols_as_ghidra_script(session_id, output_path, limit)
    elif action == "export_cfg": return await export_cfg(session_id, address, format)
    elif action == "sync_offsets_to_github": return sync_offsets_to_github(repo_name, github_token, offsets, file_path)
    elif action == "sync_symbols": return await sync_symbols(source_session_id, target_session_id, limit)
    elif action == "heal_offsets": return await heal_offsets(session_id, game_name, version, offsets_header_path)
    elif action == "diff_binaries": return await diff_binaries(session_id_old, session_id_new, limit)
    elif action == "save_binary": return await save_binary(session_id, output_path)
    else: return {"error": f"Unknown export_sync action: {action}"}
