"""knowledge tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger



def store_knowledge(key: str, summary: str) -> Any:
    """Permanently save a finding, pointer chain, or context summary about a game or binary to the local SQLite DB."""
    try:
        success = brain.store_knowledge(key, summary)
        return {"success": success, "message": f"Saved under key: {key}"}
    except Exception as e:
        return handle_error(e)

def recall_knowledge(query: str) -> Any:
    """Recall permanent findings across sessions. Leave query blank or 'list' to see all keys."""
    try:
        if query.lower() == "list" or not query:
            return {"keys": brain.list_knowledge()}
        return {"data": brain.recall_knowledge(query)}
    except Exception as e:
        return handle_error(e)

@mcp.tool()
@audit_log
def knowledge_base_tools(
    action: Literal["store_knowledge", "recall_knowledge"],
    key: str = None, summary: str = None, query: str = None
) -> Any:
    """Consolidated router for interacting with the persistent local sqlite brain database."""
    if action == "store_knowledge": return store_knowledge(key, summary)
    elif action == "recall_knowledge": return recall_knowledge(query)
    else: return {"error": f"Unknown knowledge_base action: {action}"}
