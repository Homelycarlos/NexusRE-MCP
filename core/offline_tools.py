"""
Offline analysis helpers — pure-Python, zero backend required.

These let the AI reason about bytes, strings, and constants it has already
pulled from a binary without another round-trip to IDA/Ghidra/etc. Everything
here is deterministic and dependency-free.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from typing import Any, List


def _to_bytes(data: str) -> bytes:
    """Accept hex ('48 8B' or '488b'), base64, or raw text and return bytes."""
    s = data.strip()
    compact = s.replace(" ", "").replace("0x", "").replace(",", "")
    if compact and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
        try:
            return bytes.fromhex(compact)
        except ValueError:
            pass
    return s.encode("utf-8", errors="replace")


def shannon_entropy(data: str) -> Any:
    """Shannon entropy (0-8 bits/byte). High (>7.0) suggests packed/encrypted data."""
    raw = _to_bytes(data)
    if not raw:
        return {"error": "No data."}
    freq = {}
    for b in raw:
        freq[b] = freq.get(b, 0) + 1
    entropy = -sum((c / len(raw)) * math.log2(c / len(raw)) for c in freq.values())
    if entropy > 7.0:
        verdict = "likely encrypted or compressed/packed"
    elif entropy > 6.0:
        verdict = "high - possibly encoded or compressed"
    elif entropy > 4.0:
        verdict = "moderate - typical of machine code"
    else:
        verdict = "low - typical of text, tables, or padding"
    return {"bytes": len(raw), "entropy": round(entropy, 4), "verdict": verdict}


def identify_hash(value: str) -> Any:
    """Guess a hash/encoding scheme from a hex/base64 digest string."""
    v = value.strip()
    hexlen = len(v) if re.fullmatch(r"[0-9a-fA-F]+", v) else 0
    by_len = {
        8: ["CRC32", "Adler32"],
        16: ["CRC64"],
        32: ["MD5", "MD4", "NTLM", "MD2"],
        40: ["SHA-1", "RIPEMD-160"],
        56: ["SHA-224", "SHA3-224"],
        64: ["SHA-256", "SHA3-256", "BLAKE2s"],
        96: ["SHA-384", "SHA3-384"],
        128: ["SHA-512", "SHA3-512", "BLAKE2b", "Whirlpool"],
    }
    candidates = by_len.get(hexlen, [])
    extra = []
    if v.startswith("$2a$") or v.startswith("$2b$") or v.startswith("$2y$"):
        extra.append("bcrypt")
    if v.startswith("$argon2"):
        extra.append("Argon2")
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", v) and len(v) % 4 == 0:
        extra.append("Base64-encoded data")
    return {"input_len": len(v), "hex_len": hexlen,
            "candidates": candidates + extra or ["unknown"]}


def decode_string(data: str, method: str = "auto") -> Any:
    """Decode an obfuscated string. method: base64|hex|rot13|url|gzip|zlib|auto."""
    results = {}
    s = data.strip()

    def try_(name, fn):
        try:
            out = fn()
            if out:
                results[name] = out if isinstance(out, str) else out.decode("utf-8", "replace")
        except Exception:
            pass

    want = method.lower()
    if want in ("base64", "auto"):
        try_("base64", lambda: base64.b64decode(s + "=" * (-len(s) % 4)))
    if want in ("hex", "auto"):
        try_("hex", lambda: bytes.fromhex(s.replace(" ", "").replace("0x", "")))
    if want in ("rot13", "auto"):
        try_("rot13", lambda: s.encode().translate(_ROT13))
    if want in ("url", "auto"):
        import urllib.parse
        try_("url", lambda: urllib.parse.unquote(s))
    if want in ("gzip", "auto"):
        import gzip
        try_("gzip", lambda: gzip.decompress(_to_bytes(s)))
    if want in ("zlib", "auto"):
        import zlib
        try_("zlib", lambda: zlib.decompress(_to_bytes(s)))

    if not results:
        return {"error": f"Could not decode with method '{method}'."}
    return {"decoded": results}


_ROT13 = bytes.maketrans(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    b"NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)


def xor_brute(data: str, min_len: int = 4) -> Any:
    """Brute-force single-byte XOR keys and return the most printable results."""
    raw = _to_bytes(data)
    if not raw:
        return {"error": "No data."}
    hits: List[dict] = []
    for key in range(256):
        dec = bytes(b ^ key for b in raw)
        printable = sum(1 for b in dec if 32 <= b < 127 or b in (9, 10, 13))
        ratio = printable / len(dec)
        if ratio > 0.9:
            text = dec.decode("ascii", "replace")
            if len(text.strip()) >= min_len:
                hits.append({"key": hex(key), "printable_ratio": round(ratio, 3), "text": text})
    hits.sort(key=lambda h: h["printable_ratio"], reverse=True)
    return {"candidates": hits[:10]} if hits else {"message": "No printable single-byte XOR key found."}


_MAGIC_CONSTANTS = {
    0x67452301: "MD5/SHA-1 init state (H0)",
    0xEFCDAB89: "MD5/SHA-1 init state (H1)",
    0x98BADCFE: "MD5/SHA-1 init state (H2)",
    0x10325476: "MD5/SHA-1 init state (H3)",
    0xC3D2E1F0: "SHA-1 init state (H4)",
    0x6A09E667: "SHA-256 init / BLAKE2 IV",
    0xBB67AE85: "SHA-256 init state (H1)",
    0x5BE0CD19: "SHA-256 init state (H7)",
    0xEDB88320: "CRC32 reversed polynomial (IEEE)",
    0x04C11DB7: "CRC32 polynomial (IEEE, normal)",
    0x9E3779B9: "TEA/XXTEA delta (golden ratio)",
    0x61C88647: "TEA delta (negated)",
    0xDEADBEEF: "Common debug/sentinel marker",
    0xCAFEBABE: "Java class file / Mach-O FAT magic",
    0xFEEDFACE: "Mach-O 32-bit magic",
    0x5F3759DF: "Fast inverse square root constant (Quake)",
}


def identify_constant(value: str) -> Any:
    """Recognize well-known magic constants (crypto init states, CRC polys, etc.)."""
    try:
        v = int(value, 16) if isinstance(value, str) and "x" in value.lower() else int(value, 0) if isinstance(value, str) else int(value)
    except (ValueError, TypeError):
        return {"error": f"Could not parse '{value}' as an integer."}
    v32 = v & 0xFFFFFFFF
    match = _MAGIC_CONSTANTS.get(v) or _MAGIC_CONSTANTS.get(v32)
    return {"value": hex(v), "value_u32": hex(v32),
            "identified": match or "No known magic constant match."}
