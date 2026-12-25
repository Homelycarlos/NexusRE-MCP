"""ai_tools tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger
from core.tools.navigation import get_function, get_xrefs, list_functions
from core.tools.extraction import get_strings



# ═══════════════════════════════════════════════════════════════════════════════
# Dynamic Tracing / Game Hacking Executions
# ═══════════════════════════════════════════════════════════════════════════════

async def cross_analyze(static_session: str, dynamic_session: str, address: str) -> Any:
    """
    Get decompilation from a static session + live register/memory state from a dynamic session at the same address.
    Combines static context with dynamic runtime values.
    """
    try:
        static_adapter = get_adapter(static_session)
        dyn_adapter = get_adapter(dynamic_session)
        
        results = {}
        if hasattr(static_adapter, "decompile_function"):
            results["decompiled"] = await static_adapter.decompile_function(address)
        if hasattr(static_adapter, "disassemble_at"):
            instructions = await static_adapter.disassemble_at(address)
            results["disassembly"] = [i.model_dump() for i in instructions] if instructions else []

        # Note: Dynamic adapter must expose read_registers or similar context grabber
        if hasattr(dyn_adapter, "read_registers"):
            results["registers"] = await dyn_adapter.read_registers()

        if hasattr(dyn_adapter, "read_memory"):
            results["live_bytes"] = await dyn_adapter.read_memory(address, 16)

        return results
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 3. AI FUNCTION SIMILARITY SEARCH
# ═══════════════════════════════════════════════════════════════════════════════

async def index_functions_for_similarity(session_id: str, limit: int = 200) -> Any:
    """
    Index all functions in the current binary for similarity search.
    Decompiles each function and stores a tokenized fingerprint in the brain DB.
    This MUST be run before find_similar_functions can work.
    """
    try:
        from core.similarity import similarity_engine
        adapter = get_adapter(session_id)
        session = session_manager.get_session(session_id)
        binary_name = session.binary_path.split("\\")[-1].split("/")[-1] if session else "unknown"

        funcs = await adapter.list_functions(offset=0, limit=limit)
        if not funcs:
            return {"indexed": 0, "error_message": "No functions found"}

        indexed = 0
        for func in funcs:
            addr = func.get("address", "")
            name = func.get("name", "")
            try:
                code = await adapter.decompile(addr)
                if code and len(code) > 20:
                    similarity_engine.index_function(session_id, binary_name, addr, name, code)
                    indexed += 1
            except Exception:
                continue

        return {
            "indexed": indexed,
            "total_functions": len(funcs),
            "binary": binary_name
        }
    except Exception as e:
        return handle_error(e)


async def find_similar_functions(session_id: str, address: str, top_k: int = 10, threshold: float = 0.5) -> Any:
    """
    Find functions similar to the one at the given address.
    Uses tokenized cosine similarity on decompiled code.
    Run index_functions_for_similarity first to populate the search index.
    """
    try:
        from core.similarity import similarity_engine
        adapter = get_adapter(session_id)
        code = await adapter.decompile(address)
        if not code or len(code) < 20:
            return {"error_message": "Could not decompile function at " + address}

        results = similarity_engine.find_similar(code, top_k=top_k, threshold=threshold)
        return {"query_address": address, "matches": results}
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 11. AUTO-ANNOTATOR
# ═══════════════════════════════════════════════════════════════════════════════

async def auto_annotate(session_id: str, limit: int = 200, min_confidence: float = 0.4,
                        dry_run: bool = False) -> Any:
    """
    Automatically identify and label functions in the binary.
    Decompiles the first N functions, matches against 25+ known patterns
    (crypto, networking, anti-cheat, game engines, obfuscation),
    and renames them if confidence exceeds the threshold.

    Set dry_run=True to preview matches without renaming.
    """
    try:
        from core.auto_annotator import match_function
        from core.similarity import similarity_engine
        from core.cache import decompile_cache
        adapter = get_adapter(session_id)
        session = session_manager.get_session(session_id)
        binary_name = session.binary_path.split("\\")[-1].split("/")[-1] if session else "unknown"

        funcs = await adapter.list_functions(offset=0, limit=limit)
        funcs = [f.model_dump() for f in funcs]
        if not funcs:
            return {"error_message": "No functions found"}

        # Collect addresses for batch decompile if available
        addresses = [f.get("address", "") for f in funcs if f.get("address")]
        decompiled = {}

        # Try batch decompilation first (10x faster on Ghidra)
        if hasattr(adapter, 'batch_decompile') and session and session.backend == "ghidra":
            try:
                batch_addrs = addresses if limit <= 0 else addresses[:limit]
                batch_results = await adapter.batch_decompile(batch_addrs)
                if isinstance(batch_results, dict):
                    decompiled = batch_results
                elif isinstance(batch_results, list):
                    for i, code in enumerate(batch_results):
                        if i < len(addresses):
                            decompiled[addresses[i]] = code
            except Exception:
                pass  # Fall through to sequential

        # Sequential fallback for uncached functions
        for func in funcs:
            addr = func.get("address", "")
            if addr not in decompiled:
                cache_key = f"{session_id}:decomp:{addr}"
                cached = decompile_cache.get(cache_key)
                if cached:
                    decompiled[addr] = cached
                else:
                    try:
                        code = await adapter.decompile_function(addr)
                        if code:
                            decompiled[addr] = code
                            decompile_cache.set(cache_key, code)
                    except Exception:
                        continue

        # Match against known patterns + learned patterns
        annotations = []
        for func in funcs:
            addr = func.get("address", "")
            name = func.get("name", "")
            code = decompiled.get(addr, "")
            if not code or len(code) < 20:
                continue

            # Only annotate auto-named functions
            if not (name.startswith("sub_") or name.startswith("FUN_") or name.startswith("_")):
                continue

            # Check known patterns
            matches = match_function(code)
            if matches and matches[0]["confidence"] >= min_confidence:
                best = matches[0]
                new_name = f"{best['label']}_{addr[-6:]}"

                entry = {
                    "address": addr,
                    "old_name": name,
                    "suggested_name": new_name,
                    "pattern": best["label"],
                    "category": best["category"],
                    "confidence": round(best["confidence"], 2)
                }

                if not dry_run:
                    try:
                        success = await adapter.rename_symbol(addr, new_name)
                        entry["renamed"] = success
                        if success:
                            from core.diff_engine import diff_engine
                            diff_engine.record(session_id, "auto_annotate", addr, name, new_name)
                            similarity_engine.index_function(session_id, binary_name, addr, new_name, code)
                    except Exception:
                        entry["renamed"] = False
                else:
                    entry["renamed"] = "dry_run"

                annotations.append(entry)

            # Also check learned patterns (similarity search)
            elif not matches:
                sim_results = similarity_engine.find_similar(code, threshold=0.7, top_k=1)
                if sim_results:
                    best_sim = sim_results[0]
                    suggested = f"like_{best_sim['name']}_{addr[-4:]}"
                    entry = {
                        "address": addr,
                        "old_name": name,
                        "suggested_name": suggested,
                        "pattern": f"similar_to:{best_sim['name']}",
                        "category": "learned",
                        "confidence": round(best_sim["similarity"], 2)
                    }
                    if not dry_run and best_sim["similarity"] >= 0.8:
                        try:
                            success = await adapter.rename_symbol(addr, suggested)
                            entry["renamed"] = success
                        except Exception:
                            entry["renamed"] = False
                    else:
                        entry["renamed"] = "dry_run" if dry_run else "below_threshold"
                    annotations.append(entry)

        # Category summary
        categories = {}
        for a in annotations:
            cat = a["category"]
            categories[cat] = categories.get(cat, 0) + 1

        return {
            "total_scanned": len(funcs),
            "total_decompiled": len(decompiled),
            "annotations": annotations[:100],
            "annotation_count": len(annotations),
            "category_summary": categories,
            "dry_run": dry_run
        }
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 12. PATTERN LEARNING — SUGGEST NAMES
# ═══════════════════════════════════════════════════════════════════════════════

async def suggest_names(session_id: str, address: str, top_k: int = 5) -> Any:
    """
    Suggest meaningful names for a function based on learned patterns.
    Uses the similarity engine to find functions you've previously renamed
    that look similar to this one. Self-improving as you rename more functions.
    """
    try:
        from core.similarity import similarity_engine
        from core.cache import decompile_cache
        from core.auto_annotator import match_function
        adapter = get_adapter(session_id)

        # Get decompiled code (cached or fresh)
        cache_key = f"{session_id}:decomp:{address}"
        code = decompile_cache.get(cache_key)
        if not code:
            code = await adapter.decompile_function(address)
            if code:
                decompile_cache.set(cache_key, code)
        if not code or len(code) < 20:
            return {"error_message": "Could not decompile function at " + address}

        suggestions = []

        # 1. Check known patterns
        known_matches = match_function(code)
        for m in known_matches[:3]:
            suggestions.append({
                "name": m["label"],
                "source": "known_pattern",
                "category": m["category"],
                "confidence": round(m["confidence"], 2)
            })

        # 2. Check learned patterns (similarity)
        sim_results = similarity_engine.find_similar(code, top_k=top_k, threshold=0.4)
        for r in sim_results:
            if r["name"] and not r["name"].startswith("sub_") and not r["name"].startswith("FUN_"):
                suggestions.append({
                    "name": r["name"],
                    "source": f"similar_function@{r['address']}",
                    "binary": r.get("binary", ""),
                    "confidence": round(r["similarity"], 2)
                })

        # Deduplicate and sort
        seen = set()
        unique = []
        for s in suggestions:
            if s["name"] not in seen:
                seen.add(s["name"])
                unique.append(s)
        unique.sort(key=lambda x: x["confidence"], reverse=True)

        return {
            "address": address,
            "suggestions": unique[:top_k],
            "total_indexed": similarity_engine.index_count()
        }
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 13. VULNERABILITY SCANNER
# ═══════════════════════════════════════════════════════════════════════════════

async def vuln_scan(session_id: str, limit: int = 100) -> Any:
    """
    Scan decompiled functions for security vulnerabilities.
    Checks for: buffer overflows, format strings, use-after-free,
    integer overflows, hardcoded secrets, command injection, and more.
    Returns a severity-ranked report with code snippets.
    """
    try:
        from core.vuln_scanner import scan_function, generate_report
        from core.cache import decompile_cache
        adapter = get_adapter(session_id)

        funcs = await adapter.list_functions(offset=0, limit=limit)
        funcs = [f.model_dump() for f in funcs]
        if not funcs:
            return {"error_message": "No functions found"}

        all_findings = []

        # Try batch decompile for speed
        addresses = [f.get("address", "") for f in funcs if f.get("address")]
        decompiled = {}

        if hasattr(adapter, 'batch_decompile'):
            try:
                batch_addrs = addresses if limit <= 0 else addresses[:limit]
                batch = await adapter.batch_decompile(batch_addrs)
                if isinstance(batch, dict):
                    decompiled = batch
            except Exception:
                pass

        for func in funcs:
            addr = func.get("address", "")
            name = func.get("name", "")
            code = decompiled.get(addr)

            if not code:
                cache_key = f"{session_id}:decomp:{addr}"
                code = decompile_cache.get(cache_key)
                if not code:
                    try:
                        code = await adapter.decompile_function(addr)
                        if code:
                            decompile_cache.set(cache_key, code)
                    except Exception:
                        continue

            if code:
                findings = scan_function(name, addr, code)
                all_findings.extend(findings)

        report = generate_report(all_findings)
        return report
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 16. WORKFLOW PRESETS
# ═══════════════════════════════════════════════════════════════════════════════

async def full_analysis(session_id: str = "auto", limit: int = 200) -> Any:
    """
    One-command complete binary analysis. Chains:
    1. Auto-detect session (if "auto")
    2. List all functions
    3. Auto-annotate (pattern matching)
    4. Vulnerability scan
    5. Generate summary report

    This is the "I just want to analyze this binary" button.
    """
    try:
        report = {"steps": []}

        # Step 1: Resolve session
        if session_id == "auto":
            from core.auto_session import auto_create_sessions
            results = auto_create_sessions(session_manager)
            active = [r for r in results if r["status"] in ("created", "already_exists")]
            if not active:
                return {"error_message": "No backends detected. Start IDA/Ghidra and try again."}
            session_id = active[0]["session_id"]
            report["steps"].append({
                "step": "auto_detect",
                "result": f"Using session: {session_id} ({active[0]['backend']})"
            })
        else:
            session_id = session_manager.resolve_session_id(session_id)

        adapter = get_adapter(session_id)

        # Step 2: List functions
        funcs = await adapter.list_functions(offset=0, limit=limit)
        funcs = [f.model_dump() for f in funcs]
        func_count = len(funcs) if funcs else 0
        report["steps"].append({
            "step": "list_functions",
            "result": f"Found {func_count} functions"
        })

        if not funcs:
            report["summary"] = "No functions found. Is a binary loaded?"
            return report

        # Count auto-named vs user-named
        auto_named = sum(1 for f in funcs if f.get("name", "").startswith(("sub_", "FUN_")))
        report["function_overview"] = {
            "total": func_count,
            "auto_named": auto_named,
            "user_named": func_count - auto_named
        }

        # Step 3: Auto-annotate
        from core.auto_annotator import match_function
        from core.cache import decompile_cache

        annotations = []
        decompiled_count = 0

        target_funcs = funcs if limit <= 0 else funcs[:limit]
        for func in target_funcs:
            addr = func.get("address", "")
            name = func.get("name", "")

            if not (name.startswith("sub_") or name.startswith("FUN_")):
                continue

            cache_key = f"{session_id}:decomp:{addr}"
            code = decompile_cache.get(cache_key)
            if not code:
                try:
                    code = await adapter.decompile_function(addr)
                    if code:
                        decompile_cache.set(cache_key, code)
                        decompiled_count += 1
                except Exception:
                    continue

            if code and len(code) > 20:
                matches = match_function(code)
                if matches and matches[0]["confidence"] >= 0.4:
                    annotations.append({
                        "address": addr,
                        "old_name": name,
                        "suggested": matches[0]["label"],
                        "category": matches[0]["category"],
                        "confidence": round(matches[0]["confidence"], 2)
                    })

        report["steps"].append({
            "step": "auto_annotate",
            "result": f"Identified {len(annotations)} functions from {decompiled_count} decompiled"
        })

        # Step 4: Vulnerability scan
        from core.vuln_scanner import scan_function, generate_report
        all_findings = []
        
        target_funcs = funcs if limit <= 0 else funcs[:limit]
        for func in target_funcs:
            addr = func.get("address", "")
            name = func.get("name", "")
            cache_key = f"{session_id}:decomp:{addr}"
            code = decompile_cache.get(cache_key)
            if code:
                findings = scan_function(name, addr, code)
                all_findings.extend(findings)

        vuln_report = generate_report(all_findings)
        report["steps"].append({
            "step": "vuln_scan",
            "result": f"Found {vuln_report['total_findings']} potential vulnerabilities"
        })

        # Step 5: Generate summary
        cat_summary = {}
        for a in annotations:
            cat = a["category"]
            cat_summary[cat] = cat_summary.get(cat, 0) + 1

        report["summary"] = {
            "binary_session": session_id,
            "functions_scanned": func_count,
            "functions_decompiled": decompiled_count,
            "patterns_identified": len(annotations),
            "pattern_categories": cat_summary,
            "vulnerabilities": vuln_report["by_severity"],
            "vulnerability_hotspots": vuln_report["hotspots"][:5],
            "top_annotations": annotations[:20]
        }

        return report
    except Exception as e:
        return handle_error(e)


async def quick_scan(session_id: str = "auto") -> Any:
    """
    Quick 30-second binary overview. Returns:
    - Function count and naming stats
    - Top 10 most interesting functions (by size)
    - Import/export summary
    - Quick vuln check on largest functions

    Perfect for "what am I looking at?" moments.
    """
    try:
        if session_id == "auto":
            from core.auto_session import auto_create_sessions
            results = auto_create_sessions(session_manager)
            active = [r for r in results if r["status"] in ("created", "already_exists")]
            if not active:
                return {"error_message": "No backends detected. Start a RE tool and try again."}
            session_id = active[0]["session_id"]

        session_id = session_manager.resolve_session_id(session_id)
        adapter = get_adapter(session_id)

        overview = {"session_id": session_id}

        # Functions
        funcs = await adapter.list_functions(offset=0, limit=500)
        funcs = [f.model_dump() for f in funcs]
        
        # Local Offline Auto-Triage (Zero-Token Heuristics)
        triage_labels = {"crypto": 0, "network": 0, "math": 0}
        try:
            import capstone
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            for f in funcs[:100]: # Scan first 100 for speed
                addr = f.get("address", "")
                if not addr: continue
                addr_int = int(addr, 16) if isinstance(addr, str) else addr
                # Attempt to grab some instructions
                instrs = await adapter.disassemble_at(addr_int)
                if instrs:
                    text_blob = " ".join([str(i).lower() for i in instrs])
                    # Magic numbers for crypto (e.g., AES Te0)
                    if "c63f" in text_blob or "a5c6" in text_blob:
                        triage_labels["crypto"] += 1
                        f["heuristic_label"] = "[CRYPTO]"
                    # Common network socket setup calls
                    elif "ws2_32" in text_blob or "socket" in text_blob:
                        triage_labels["network"] += 1
                        f["heuristic_label"] = "[NETWORK]"
                    # Heavy math operations
                    elif "fdiv" in text_blob or "fmul" in text_blob or "div" in text_blob:
                        triage_labels["math"] += 1
                        f["heuristic_label"] = "[MATH]"
        except Exception:
            pass
            
        if funcs:
            overview["function_count"] = len(funcs)
            overview["auto_triage_results"] = triage_labels
            auto_named = sum(1 for f in funcs if f.get("name", "").startswith(("sub_", "FUN_")))
            overview["auto_named"] = auto_named
            overview["user_named"] = len(funcs) - auto_named

            # Sort by size descending
            sized = [f for f in funcs if f.get("size", 0) > 0]
            sized.sort(key=lambda x: x.get("size", 0), reverse=True)
            overview["largest_functions"] = [
                {"name": f.get("name"), "address": f.get("address"), "size": f.get("size")}
                for f in sized[:10]
            ]

        # Imports
        try:
            imports = await adapter.get_imports(0, 20)
            if imports:
                overview["imports_sample"] = [i.model_dump() for i in imports[:10]]
                overview["import_count"] = len(imports)
        except Exception:
            overview["imports_sample"] = "unavailable"

        # Strings
        try:
            strings = await adapter.list_strings(0, 20)
            if strings:
                overview["interesting_strings"] = [s.model_dump() for s in strings[:10]]
        except Exception:
            overview["interesting_strings"] = "unavailable"

        return overview
    except Exception as e:
        return handle_error(e)


async def smart_search(session_id: str, query: str) -> Any:
    """
    Intelligently search a binary for logic related to a query.
    It first searches function names. If no/few matches are found (like in stripped binaries),
    it automatically searches for strings matching the query and resolves their cross-references
    to find the underlying functions.
    """
    try:
        results = []
        
        # 1. Search Function Names
        funcs = await list_functions(session_id, offset=0, limit=20, filter_str=query)
        if isinstance(funcs, list) and len(funcs) > 0:
            for f in funcs:
                f["match_type"] = "function_name"
                results.append(f)
                
        # 2. Search Strings
        strings = await get_strings(session_id, offset=0, limit=20, filter_str=query)
        if isinstance(strings, list) and len(strings) > 0:
            for s in strings:
                str_addr = s.get("address")
                str_val = s.get("value") or s.get("string", "")
                if str_addr:
                    # Get xrefs to this string
                    xrefs = await get_xrefs(session_id, str_addr)
                    if isinstance(xrefs, list):
                        for xref in xrefs:
                            # xrefs to strings have 'frm' (the instruction address)
                            xref_frm = xref.get("frm")
                            if xref_frm:
                                # Get the function containing this instruction
                                func = await get_function(session_id, xref_frm)
                                if isinstance(func, dict) and "error_message" not in func:
                                    func["match_type"] = "string_xref"
                                    func["matched_string"] = str_val
                                    func["string_address"] = str_addr
                                    results.append(func)
                                    
        # Deduplicate by function address
        unique_results = {}
        for r in results:
            addr = r.get("address")
            if addr and addr not in unique_results:
                unique_results[addr] = r
                
        return {"query": query, "total_matches": len(unique_results), "matches": list(unique_results.values())}
    except Exception as e:
        return handle_error(e)

@mcp.tool()
@audit_log
async def ai_intelligence_tools(
    action: Literal["auto_annotate", "suggest_names", "vuln_scan", "index_functions_for_similarity", "find_similar_functions", "full_analysis", "quick_scan", "cross_analyze", "smart_search"],
    session_id: str = None, limit: int = 200, min_confidence: float = 0.4, address: str = None, top_k: int = 5, threshold: float = 0.5, static_session: str = None, dynamic_session: str = None, query: str = None
) -> Any:
    """Consolidated router for running AI-driven automated reverse engineering."""
    if action == "auto_annotate": return await auto_annotate(session_id, limit, min_confidence)
    elif action == "suggest_names": return await suggest_names(session_id, address, top_k)
    elif action == "vuln_scan": return await vuln_scan(session_id, limit)
    elif action == "index_functions_for_similarity": return await index_functions_for_similarity(session_id, limit)
    elif action == "find_similar_functions": return await find_similar_functions(session_id, address, top_k, threshold)
    elif action == "full_analysis": return await full_analysis(session_id, limit)
    elif action == "quick_scan": return await quick_scan(session_id)
    elif action == "cross_analyze": return await cross_analyze(static_session, dynamic_session, address)
    elif action == "smart_search": return await smart_search(session_id, query)
    else: return {"error": f"Unknown ai_intelligence action: {action}"}
