"""pipeline tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger



@mcp.tool()
@audit_log
async def execute_backend_action(session_id: str, action: str, kwargs_json: str = "{}") -> Any:
    """Executes any dynamically mapped backend action on the connected adapter."""
    try:
        adapter = get_adapter(session_id)
        if not hasattr(adapter, action):
            return {"error": f"Action '{action}' is not supported by this backend."}
        method = getattr(adapter, action)
        import json
        kwargs = json.loads(kwargs_json)
        
        import inspect
        if inspect.iscoroutinefunction(method):
            result = await method(**kwargs)
        else:
            result = method(**kwargs)
            
        return {"result": result}
    except Exception as e:
        return handle_error(e)


# ==============================================================================
# PIPELINE EXECUTION
# ==============================================================================

@mcp.tool()
@audit_log
async def execute_pipeline(session_id: str, pipeline_json: str) -> Any:
    """Execute a multi-step sequence natively.
    pipeline_json is a JSON array of dicts: {"action": "...", "args": {...}}
    """
    import json
    try:
        pipeline = json.loads(pipeline_json)
        results = []
        for step in pipeline:
            action = step.get("action")
            args = step.get("args", {})
            adapter = get_adapter(session_id)
            if hasattr(adapter, action):
                method = getattr(adapter, action)
                import inspect
                if inspect.iscoroutinefunction(method):
                    res = await method(**args)
                else:
                    res = method(**args)
                results.append({"action": action, "result": res})
            else:
                results.append({"action": action, "error": f"Action '{action}' is not supported."})
        return {"pipeline_results": results}
    except Exception as e:
        return handle_error(e)
