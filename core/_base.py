import json
import logging
import importlib
import pkgutil
import os
import time
import secrets
import pathlib
from typing import List, Optional, Any, Dict
from mcp.server.fastmcp import FastMCP
from .session import SessionManager
from schemas.models import (
    FunctionSchema, StringSchema, XrefSchema,
    InstructionSchema, CommentSchema, GlobalVarSchema,
    SegmentSchema, ImportSchema, ExportSchema, ErrorSchema
)

def _init_auth_token() -> str:
    auth_dir = pathlib.Path.home() / ".nexusre"
    auth_dir.mkdir(parents=True, exist_ok=True)
    token_file = auth_dir / "auth_token"
    
    if token_file.exists():
        with open(token_file, "r") as f:
            token = f.read().strip()
            if token:
                os.environ["NEXUSRE_API_KEY"] = token
                return token
                
    token = secrets.token_hex(32)
    with open(token_file, "w") as f:
        f.write(token)
    os.environ["NEXUSRE_API_KEY"] = token
    return token

AUTH_TOKEN = _init_auth_token()


# ── Plugin Auto-Discovery ─────────────────────────────────────────────────
# Dynamically load all adapter modules from the adapters/ directory.
# Drop a new .py file in adapters/ and it auto-registers — no manual imports.
_ADAPTER_REGISTRY: Dict[str, type] = {}

def _discover_adapters():
    """Scan adapters/ directory and register all adapter classes."""
    adapters_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "adapters")
    for _, module_name, _ in pkgutil.iter_modules([adapters_dir]):
        if module_name.startswith("_") or module_name == "base":
            continue
        try:
            mod = importlib.import_module(f"adapters.{module_name}")
            # Find the adapter class (anything ending in 'Adapter')
            for attr_name in dir(mod):
                obj = getattr(mod, attr_name)
                if isinstance(obj, type) and attr_name.endswith("Adapter") and attr_name != "BaseAdapter":
                    # Map backend name -> class
                    backend_key = module_name.lower()
                    _ADAPTER_REGISTRY[backend_key] = obj
        except Exception:
            pass  # Skip adapters with missing dependencies

_discover_adapters()

# Command audit log for dashboard
_command_log: List[dict] = []

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("NexusRE")

mcp = FastMCP("NexusRE-MCP Server")
session_manager = SessionManager()

def get_adapter(session_id: str):
    session = session_manager.get_session(session_id)
    if not session:
        raise ValueError(f"Invalid session ID: {session_id}. Use init_session first, or pass 'auto' if you have one session.")

    backend = session.backend
    # Map backend name aliases
    alias_map = {"ce": "cheatengine", "radare2": "r2"}

    registry_key = alias_map.get(backend, backend)

    adapter_cls = _ADAPTER_REGISTRY.get(registry_key)
    if not adapter_cls:
        raise ValueError(f"No adapter found for backend '{backend}'. Available: {list(_ADAPTER_REGISTRY.keys())}")

    # Different adapters take different constructor args
    headless_backends = {"r2", "radare2", "frida", "gdb", "kernel", "dma"}
    no_arg_backends = set()  # No truly arg-less backends currently

    if backend in no_arg_backends:
        adapter = adapter_cls()
    elif backend in headless_backends:
        adapter = adapter_cls(session.binary_path)
    else:
        adapter = adapter_cls(session.backend_url)

    # Error recovery: verify the adapter is alive for HTTP adapters with fast retry
    if backend not in headless_backends:
        import urllib.request
        url = session.backend_url
        max_retries = 3
        connected = False
        for attempt in range(max_retries):
            try:
                req = urllib.request.Request(url, method='GET')
                req.add_header('Connection', 'close')
                urllib.request.urlopen(req, timeout=1.0)
                connected = True
                break
            except Exception:
                time.sleep(0.1) # Fast retry
        
        if not connected:
            logger.warning(f"Backend at {session.backend_url} unreachable after {max_retries} retries. Proceeding anyway.")

    return adapter

def _log_command(tool_name: str, args: dict, result: Any, session_id: str = None, duration_ms: int = 0):
    """Append to in-memory audit log and persist to brain DB."""
    _command_log.append({
        "timestamp": time.time(),
        "tool": tool_name,
        "args": args,
        "success": not isinstance(result, dict) or "error_message" not in result
    })
    # Keep last 500 entries in memory
    if len(_command_log) > 500:
        _command_log.pop(0)
    # Persist to brain DB
    try:
        from .memory import brain
        result_summary = str(result)[:500] if result else ""
        brain.log_request(session_id or "unknown", tool_name, args or {}, result_summary, duration_ms)
    except Exception:
        pass

import functools
import inspect

def audit_log(func):
    """Decorator to automatically log tool execution telemetry."""
    if inspect.iscoroutinefunction(func):
        @functools.wraps(func)
        async def async_wrapper(*args, **kwargs):
            start_time = time.time()
            result = None
            try:
                result = await func(*args, **kwargs)
                return result
            finally:
                action = kwargs.get('action', func.__name__)
                session_id = kwargs.get('session_id', 'unknown')
                duration_ms = int((time.time() - start_time) * 1000)
                _log_command(action, kwargs, result, session_id, duration_ms)
        return async_wrapper
    else:
        @functools.wraps(func)
        def sync_wrapper(*args, **kwargs):
            start_time = time.time()
            result = None
            try:
                result = func(*args, **kwargs)
                return result
            finally:
                action = kwargs.get('action', func.__name__)
                session_id = kwargs.get('session_id', 'unknown')
                duration_ms = int((time.time() - start_time) * 1000)
                _log_command(action, kwargs, result, session_id, duration_ms)
        return sync_wrapper

def handle_error(e: Exception) -> dict:
    logger.error(f"Error executing tool: {e}")
    return ErrorSchema(error_message=str(e), error_code="TOOL_ERROR").model_dump()

# ═══════════════════════════════════════════════════════════════════════════════
# AI Context Memory (Persistent Brain)
# ═══════════════════════════════════════════════════════════════════════════════

from .memory import brain



# ═══════════════════════════════════════════════════════════════════════════════
# Offline Analysis (zero-backend, pure-Python helpers)
# ═══════════════════════════════════════════════════════════════════════════════
from typing import Literal

# ==============================================================================
# BACKGROUND EVENT POLLING
# ==============================================================================

import threading
import asyncio
import time

async def _poll_all_sessions():
    sessions = list(session_manager._sessions.keys())
    for sid in sessions:
        try:
            adapter = get_adapter(sid)
            if hasattr(adapter, "poll_events"):
                import inspect
                method = adapter.poll_events
                if inspect.iscoroutinefunction(method):
                    res = await method()
                else:
                    res = method()
                
                if res and "events" in res and res["events"]:
                    for evt in res["events"]:
                        logger.info(f"[EVENT] Session {sid}: {evt}")
        except Exception:
            pass

def background_event_poller():
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    while True:
        try:
            loop.run_until_complete(_poll_all_sessions())
        except Exception as e:
            logger.debug(f"Event poller error: {e}")
        time.sleep(5.0)  # 5s interval — was 0.1s (10Hz), which burned CPU

poller_thread = threading.Thread(target=background_event_poller, daemon=True)
poller_thread.start()

# ==============================================================================
# OFFENSIVE TOOLING
# ==============================================================================

import ctypes
import binascii
