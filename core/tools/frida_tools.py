"""frida_tools tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger




async def instrument_execution(session_id: str, javascript_code: str) -> Any:
    """[FRIDA Backend Only] Inject dynamic javascript hooks into the intercepted process."""
    try:
        adapter = get_adapter(session_id)
        res = await getattr(adapter, 'instrument_execution')(javascript_code)
        return {"outputs": res}
    except AttributeError:
        return handle_error(Exception("The selected backend does not support dynamic Frida execution hooks."))
    except Exception as e:
        return handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# 10. FRIDA SNIPPET LIBRARY
# ═══════════════════════════════════════════════════════════════════════════════

def list_frida_snippets() -> str:
    """
    List all available Frida hook snippets (built-in + custom).
    Built-in snippets: function_hooker, return_spoofer, argument_logger,
    memory_read_watcher, module_export_scanner, anti_debug_bypass, string_tracer.
    """
    try:
        from core.frida_library import frida_library
        snippets = frida_library.list_snippets()
        lines = ["=== NexusRE Frida Snippet Library ===\n"]
        for s in snippets:
            params_str = ", ".join(s.get("params", []))
            lines.append(f"  [{s['source']}] {s['name']}")
            lines.append(f"    {s['description']}")
            if params_str:
                lines.append(f"    Params: {params_str}")
            lines.append("")
        return "\n".join(lines)
    except Exception as e:
        return handle_error(e)


def render_frida_snippet(snippet_name: str, address: str = "", func_name: str = "",
                         spoof_value: str = "1", arg_count: str = "4",
                         size: str = "8", module_name: str = "") -> str:
    """
    Render a Frida snippet template with the given parameters.
    Returns ready-to-deploy JavaScript code for Frida.

    Example: render_frida_snippet("function_hooker", address="0x140001000", func_name="DecryptPawn")
    """
    try:
        from core.frida_library import frida_library
        params = {
            "address": address, "func_name": func_name,
            "spoof_value": spoof_value, "arg_count": arg_count,
            "size": size, "module_name": module_name
        }
        # Filter out empty params
        params = {k: v for k, v in params.items() if v}
        result = frida_library.render_snippet(snippet_name, params)
        if result is None:
            return f"Snippet '{snippet_name}' not found. Use list_frida_snippets to see available snippets."
        return result
    except Exception as e:
        return handle_error(e)


def save_frida_snippet(name: str, description: str, template: str,
                       params: str = "", category: str = "custom") -> str:
    """
    Save a custom Frida snippet to the library for reuse across sessions.
    The template uses Python-style {param_name} placeholders.
    params: Comma-separated list of parameter names (e.g. "address,func_name")
    """
    try:
        from core.frida_library import frida_library
        param_list = [p.strip() for p in params.split(",") if p.strip()] if params else []
        success = frida_library.save_snippet(name, description, template, param_list, category)
        if success:
            return f"Snippet '{name}' saved successfully."
        return f"Failed to save snippet '{name}'."
    except Exception as e:
        return handle_error(e)

async def auto_frida_hook_generator(session_id: str, address: str) -> Any:
    """Automatically generate a Frida hook script based on the function's signature and calling convention."""
    try:
        adapter = get_adapter(session_id)
        # Try to get function details
        func_details = await adapter.get_function(address)
        if not func_details:
            return {"error": "Could not retrieve function details for Frida hook generation"}
            
        name = func_details.name if hasattr(func_details, 'name') else "unknown_func"
        # Generate generic Frida hook based on what we know
        script = f"""
// Auto-generated Frida hook for {name} at {address}
Interceptor.attach(ptr("{address}"), {{
    onEnter: function(args) {{
        console.log("[+] Called {name} at " + this.context.pc);
        // Add argument parsing here based on calling convention
        // e.g. console.log("Arg0: " + args[0]);
    }},
    onLeave: function(retval) {{
        console.log("[-] {name} returned: " + retval);
    }}
}});
"""
        return {"script": script}
    except Exception as e:
        return handle_error(e)

@mcp.tool()
@audit_log
async def frida_scripting_tools(
    action: Literal["list_frida_snippets", "render_frida_snippet", "save_frida_snippet", "instrument_execution", "auto_frida_hook_generator"],
    session_id: str = None, javascript_code: str = None, snippet_name: str = None, address: str = "", func_name: str = "", name: str = None, description: str = None, template: str = None
) -> Any:
    """Consolidated router for Frida dynamic instrumentation templates and execution."""
    if action == "list_frida_snippets": return list_frida_snippets()
    elif action == "render_frida_snippet": return render_frida_snippet(snippet_name, address, func_name)
    elif action == "save_frida_snippet": return save_frida_snippet(name, description, template)
    elif action == "instrument_execution": return await instrument_execution(session_id, javascript_code)
    elif action == "auto_frida_hook_generator": return await auto_frida_hook_generator(session_id, address)
    else: return {"error": f"Unknown frida_scripting action: {action}"}
