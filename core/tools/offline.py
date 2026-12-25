"""offline tools — part of NexusRE-MCP (split from the former monolithic server.py)."""
import json, os, time
from typing import List, Optional, Any, Dict, Literal
from core._base import *  # noqa: F401,F403
from core._base import mcp, session_manager, get_adapter, handle_error, audit_log, logger



@mcp.tool()
@audit_log
def offline_analysis_tools(
    action: Literal["entropy", "identify_hash", "decode_string", "xor_brute", "identify_constant", "file_format"],
    data: str = "", value: str = "", method: str = "auto", min_len: int = 4
) -> Any:
    """Zero-backend analysis of bytes/strings/constants the AI already has in hand.

    - entropy:            Shannon entropy of `data` (hex/base64/text) — detect packing/encryption.
    - identify_hash:      guess the hash/encoding scheme of `value`.
    - decode_string:      decode `data` via `method` (base64|hex|rot13|url|gzip|zlib|auto).
    - xor_brute:          brute single-byte XOR keys over `data`, rank by printability.
    - identify_constant:  recognize a magic constant in `value` (crypto IVs, CRC polys, TEA delta...).
    - file_format:        identify a file/blob type from its leading magic bytes in `data`.
    """
    from core import offline_tools as _ot
    try:
        if action == "entropy": return _ot.shannon_entropy(data)
        elif action == "identify_hash": return _ot.identify_hash(value or data)
        elif action == "decode_string": return _ot.decode_string(data, method)
        elif action == "xor_brute": return _ot.xor_brute(data, min_len)
        elif action == "identify_constant": return _ot.identify_constant(value or data)
        elif action == "file_format": return _ot.identify_file_format(data)
        else: return {"error": f"Unknown offline_analysis action: {action}"}
    except Exception as e:
        return handle_error(e)
