"""
NexusRE-MCP server entry point.

The implementation is split across ``core/_base.py`` (shared infrastructure:
the FastMCP instance, adapter discovery/resolution, session manager, audit
logging, error handling, and the background event poller) and ``core/tools/*.py``
(one module per tool domain). This module wires them together:

* importing each tool module registers its ``@mcp.tool()`` routers on the
  shared ``mcp`` instance, and
* the star-imports re-export every public symbol, so ``from core.server import
  <name>`` keeps working for ``main.py`` and the test-suite.

``list_capabilities`` lives here, after all tool modules are imported, so its
``globals()`` introspection sees every registered router.
"""
from typing import Any, Dict

from core._base import *  # noqa: F401,F403
from core._base import mcp, _ADAPTER_REGISTRY, get_adapter, session_manager, handle_error, audit_log, logger

# Importing each domain module registers its MCP tools (decorator side effect)
# and, via the star-imports below, re-exports its functions from core.server.
from core.tools.session_tools import *   # noqa: F401,F403
from core.tools.navigation import *      # noqa: F401,F403
from core.tools.extraction import *      # noqa: F401,F403
from core.tools.decompilation import *   # noqa: F401,F403
from core.tools.memory_tools import *    # noqa: F401,F403
from core.tools.modification import *    # noqa: F401,F403
from core.tools.structural import *      # noqa: F401,F403
from core.tools.signatures import *      # noqa: F401,F403
from core.tools.game import *            # noqa: F401,F403
from core.tools.ai_tools import *        # noqa: F401,F403
from core.tools.sandbox import *         # noqa: F401,F403
from core.tools.export_sync import *     # noqa: F401,F403
from core.tools.frida_tools import *     # noqa: F401,F403
from core.tools.knowledge import *       # noqa: F401,F403
from core.tools.history import *         # noqa: F401,F403
from core.tools.exploitation import *    # noqa: F401,F403
from core.tools.offline import *         # noqa: F401,F403
from core.tools.pipeline import *        # noqa: F401,F403


@mcp.tool()
def list_capabilities(router: str = "") -> Any:
    """Discover everything NexusRE can do: a machine-readable map of every
    consolidated router tool and the `action` values each one accepts.

    Call this first to learn the toolset — the router pattern hides sub-actions
    behind a single `action` argument, so this is how an AI sees the full menu.
    Pass `router` (e.g. "decompilation_tools") to inspect just one.
    """
    import typing as _t
    routers: Dict[str, Any] = {}
    for gname, gobj in list(globals().items()):
        if not (gname.endswith("_tools") or gname in ("execute_backend_action", "execute_pipeline")):
            continue
        fn = getattr(gobj, "__wrapped__", gobj)
        if not callable(fn):
            continue
        annotations = getattr(fn, "__annotations__", {})
        action_hint = annotations.get("action")
        actions = list(_t.get_args(action_hint)) if action_hint is not None else []
        doc = (fn.__doc__ or "").strip().splitlines()
        routers[gname] = {
            "description": doc[0].strip() if doc else "",
            "actions": actions,
        }
    if router:
        return {router: routers.get(router, {"error": f"Unknown router '{router}'"})}
    total_actions = sum(len(r["actions"]) for r in routers.values())
    return {"routers": routers, "router_count": len(routers), "action_count": total_actions}
