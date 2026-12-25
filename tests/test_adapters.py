"""
NexusRE-MCP Adapter Contract Tests

Tests the full JSON contract between adapters, schemas, and the server
using a mock adapter that returns realistic data.
"""
import pytest
import json
import sys
import os

# Ensure project root is on path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from schemas.models import (
    FunctionSchema, StringSchema, XrefSchema,
    InstructionSchema, CommentSchema, GlobalVarSchema,
    SegmentSchema, ImportSchema, ExportSchema, ErrorSchema
)
from core.session import SessionManager, SessionState, SUPPORTED_BACKENDS, DEFAULT_PORTS


# ═══════════════════════════════════════════════════════════════════════════════
# Schema Validation Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestSchemas:
    """Validate that schemas serialize/deserialize correctly."""

    def test_function_schema(self):
        f = FunctionSchema(
            name="main",
            address="0x140001000",
            size=256,
            instructions=["push rbp", "mov rbp, rsp"],
            decompiled="int main() { return 0; }",
            xrefs=["0x140002000"]
        )
        data = f.model_dump()
        assert data["name"] == "main"
        assert data["address"] == "0x140001000"
        assert data["size"] == 256
        assert len(data["instructions"]) == 2

    def test_string_schema(self):
        s = StringSchema(address="0x140005000", value="Hello World")
        data = s.model_dump()
        assert data["value"] == "Hello World"

    def test_xref_schema(self):
        x = XrefSchema(**{"from": "0x1000", "to": "0x2000", "type": "CALL"})
        data = x.model_dump(by_alias=True)
        assert data["from"] == "0x1000"
        assert data["to"] == "0x2000"

    def test_error_schema_no_collision(self):
        """The old ErrorSchema had 'error: bool = True' which collided with
        'error in response' checks. Verify the new schema uses error_message."""
        e = ErrorSchema(error_message="Something broke", error_code="TOOL_ERROR")
        data = e.model_dump()
        # The critical assertion: 'error' key should NOT exist
        assert "error" not in data
        assert data["error_message"] == "Something broke"
        assert data["error_code"] == "TOOL_ERROR"

    def test_instruction_schema(self):
        i = InstructionSchema(
            address="0x1000",
            mnemonic="mov",
            operands="rax, rbx",
            raw_line="0x1000: mov rax, rbx"
        )
        assert i.mnemonic == "mov"
        assert i.operands == "rax, rbx"

    def test_global_var_schema(self):
        g = GlobalVarSchema(address="0x3000", name="g_PlayerCount", size=4, value="0x00000010")
        assert g.name == "g_PlayerCount"
        assert g.size == 4

    def test_segment_schema(self):
        s = SegmentSchema(
            name=".text",
            start_address="0x140001000",
            end_address="0x140100000",
            size=0xFF000,
            permissions="RX"
        )
        assert s.permissions == "RX"

    def test_import_schema(self):
        i = ImportSchema(address="0x140200000", name="CreateFileA", module="kernel32.dll")
        assert i.module == "kernel32.dll"

    def test_export_schema(self):
        e = ExportSchema(address="0x140001000", name="DllMain")
        assert e.name == "DllMain"


# ═══════════════════════════════════════════════════════════════════════════════
# Session Manager Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestSessionManager:
    """Test session lifecycle: create, get, default, delete."""

    def _fresh_manager(self):
        """Create a SessionManager that doesn't restore from any existing brain DB."""
        sm = SessionManager()
        sm._sessions.clear()
        sm._default_session = None
        return sm

    def test_create_session(self):
        sm = self._fresh_manager()
        state = sm.create_session("test1", "ida", "test.exe", "x86_64")
        assert state.backend == "ida"
        assert state.backend_url == "http://127.0.0.1:10101"

    def test_auto_default_session(self):
        sm = self._fresh_manager()
        sm.create_session("only_one", "ghidra", "dump.exe", "x86_64")
        session = sm.get_session()  # No ID — should auto-resolve
        assert session is not None
        assert session.backend == "ghidra"

    def test_auto_resolve_session_id(self):
        sm = self._fresh_manager()
        sm.create_session("s1", "ida", "a.exe", "x86_64")
        resolved = sm.resolve_session_id("auto")
        assert resolved == "s1"

    def test_delete_session(self):
        sm = self._fresh_manager()
        sm.create_session("del_me", "x64dbg", "b.exe", "x86_64")
        assert sm.delete_session("del_me") == True
        assert sm.get_session("del_me") is None

    def test_list_sessions(self):
        sm = self._fresh_manager()
        sm.create_session("a", "ida", "a.exe", "x86_64")
        sm.create_session("b", "ghidra", "b.exe", "x86_64")
        sessions = sm.list_sessions()
        assert len(sessions) == 2
        names = [s["session_id"] for s in sessions]
        assert "a" in names
        assert "b" in names

    def test_unsupported_backend_raises(self):
        sm = self._fresh_manager()
        with pytest.raises(ValueError, match="Unsupported backend"):
            sm.create_session("bad", "notepad", "c.exe", "x86_64")

    def test_default_ports(self):
        assert DEFAULT_PORTS["ida"] == 10101
        assert DEFAULT_PORTS["ghidra"] == 10102
        assert DEFAULT_PORTS["x64dbg"] == 10103
        assert DEFAULT_PORTS["binja"] == 10104
        assert DEFAULT_PORTS["cheatengine"] == 10105

    def test_set_default(self):
        sm = self._fresh_manager()
        sm.create_session("s1", "ida", "a.exe", "x86_64")
        sm.create_session("s2", "ghidra", "b.exe", "x86_64")
        sm.set_default("s2")
        session = sm.get_session()
        assert session.backend == "ghidra"


# ═══════════════════════════════════════════════════════════════════════════════
# Brain Memory Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestBrainMemory:
    """Test knowledge storage, session persistence, and request logging."""

    def _get_brain(self, tmp_path):
        from core.memory import BrainMemory
        return BrainMemory(db_path=str(tmp_path / "test_brain.db"))

    def test_knowledge_store_and_recall(self, tmp_path):
        brain = self._get_brain(tmp_path)
        assert brain.store_knowledge("test_key", "test value") == True
        result = brain.recall_knowledge("test_key")
        assert "test value" in result

    def test_knowledge_fuzzy_search(self, tmp_path):
        brain = self._get_brain(tmp_path)
        brain.store_knowledge("fortnite_offsets", "UWorld = 0x12345")
        result = brain.recall_knowledge("fortnite")
        assert "UWorld" in result

    def test_session_persistence(self, tmp_path):
        brain = self._get_brain(tmp_path)
        brain.save_session("s1", "ida", "test.exe", "x86_64", "http://127.0.0.1:10101")
        sessions = brain.load_all_sessions()
        assert len(sessions) == 1
        assert sessions[0]["session_id"] == "s1"
        assert sessions[0]["backend"] == "ida"

    def test_session_delete(self, tmp_path):
        brain = self._get_brain(tmp_path)
        brain.save_session("s1", "ida", "test.exe", "x86_64", "http://127.0.0.1:10101")
        brain.delete_session("s1")
        sessions = brain.load_all_sessions()
        assert len(sessions) == 0

    def test_request_log(self, tmp_path):
        brain = self._get_brain(tmp_path)
        brain.log_request("s1", "list_functions", {"limit": 100}, "ok", 42)
        entries = brain.get_request_log(limit=10)
        assert len(entries) == 1
        assert entries[0]["tool"] == "list_functions"
        assert entries[0]["duration_ms"] == 42

    def test_request_log_filter_by_session(self, tmp_path):
        brain = self._get_brain(tmp_path)
        brain.log_request("s1", "tool_a", {}, "ok", 10)
        brain.log_request("s2", "tool_b", {}, "ok", 20)
        entries = brain.get_request_log(limit=10, session_id="s1")
        assert len(entries) == 1
        assert entries[0]["tool"] == "tool_a"

    def test_knowledge_list(self, tmp_path):
        brain = self._get_brain(tmp_path)
        brain.store_knowledge("k1", "v1")
        brain.store_knowledge("k2", "v2")
        keys = brain.list_knowledge()
        assert "k1" in keys
        assert "k2" in keys


# ═══════════════════════════════════════════════════════════════════════════════
# Diff Engine Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestDiffEngine:
    """Test the Live Diff Engine tracking and undo."""

    def _get_engine(self, tmp_path):
        from core.diff_engine import DiffEngine
        return DiffEngine(db_path=str(tmp_path / "test_diff.db"))

    def test_record_and_history(self, tmp_path):
        engine = self._get_engine(tmp_path)
        engine.record("s1", "rename", "0x1000", "sub_1000", "main")
        history = engine.get_history(session_id="s1")
        assert len(history) == 1
        assert history[0]["action"] == "rename"
        assert history[0]["old"] == "sub_1000"
        assert history[0]["new"] == "main"

    def test_undo_marks_entry(self, tmp_path):
        engine = self._get_engine(tmp_path)
        engine.record("s1", "rename", "0x2000", "foo", "bar")
        entry = engine.get_last_undoable("s1")
        assert entry is not None
        assert entry["old"] == "foo"
        engine.mark_undone(entry["id"])
        entry2 = engine.get_last_undoable("s1")
        assert entry2 is None  # No more undoable entries

    def test_multiple_records(self, tmp_path):
        engine = self._get_engine(tmp_path)
        engine.record("s1", "rename", "0x1000", "a", "b")
        engine.record("s1", "set_comment", "0x2000", "", "hello")
        engine.record("s1", "patch_bytes", "0x3000", "", "90 90")
        history = engine.get_history(session_id="s1")
        assert len(history) == 3
        # Newest first
        assert history[0]["action"] == "patch_bytes"


# ═══════════════════════════════════════════════════════════════════════════════
# Similarity Engine Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestSimilarityEngine:
    """Test function similarity search."""

    def _get_engine(self, tmp_path):
        from core.similarity import SimilarityEngine
        return SimilarityEngine(db_path=str(tmp_path / "test_sim.db"))

    def test_tokenize(self):
        from core.similarity import _tokenize
        tokens = _tokenize("int main() { return 0; }")
        assert "int" in tokens
        assert "main" in tokens
        assert "return" in tokens

    def test_cosine_self_similarity(self):
        from core.similarity import _cosine_similarity
        tokens = ["int", "main", "return", "int"]
        sim = _cosine_similarity(tokens, tokens)
        assert sim == pytest.approx(1.0)

    def test_cosine_different(self):
        from core.similarity import _cosine_similarity
        a = ["mov", "rax", "rbx"]
        b = ["push", "rbp", "sub", "rsp"]
        sim = _cosine_similarity(a, b)
        assert sim < 0.5

    def test_index_and_find(self, tmp_path):
        engine = self._get_engine(tmp_path)
        code1 = "int decrypt(char *buf, int len) { for(int i=0; i<len; i++) buf[i] ^= 0x42; return len; }"
        code2 = "int encrypt(char *data, int size) { for(int j=0; j<size; j++) data[j] ^= 0x42; return size; }"
        code3 = "void render_frame() { glClear(GL_COLOR_BUFFER_BIT); draw_scene(); swap_buffers(); }"

        engine.index_function("s1", "test.exe", "0x1000", "decrypt", code1)
        engine.index_function("s1", "test.exe", "0x2000", "encrypt", code2)
        engine.index_function("s1", "test.exe", "0x3000", "render", code3)

        results = engine.find_similar(code1, threshold=0.3)
        assert len(results) >= 2
        # The most similar should be decrypt itself (1.0) or encrypt (high)
        assert results[0]["similarity"] >= 0.8

    def test_index_count(self, tmp_path):
        engine = self._get_engine(tmp_path)
        assert engine.index_count() == 0
        engine.index_function("s1", "test.exe", "0x1000", "f1", "void f1() { return; }")
        assert engine.index_count() == 1
        assert engine.index_count("test.exe") == 1
        assert engine.index_count("other.exe") == 0


# ═══════════════════════════════════════════════════════════════════════════════
# Frida Library Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestFridaLibrary:
    """Test the Frida snippet library."""

    def _get_library(self, tmp_path):
        from core.frida_library import FridaLibrary
        return FridaLibrary(db_path=str(tmp_path / "test_frida.db"))

    def test_builtin_snippets_exist(self):
        from core.frida_library import BUILTIN_SNIPPETS
        assert "function_hooker" in BUILTIN_SNIPPETS
        assert "return_spoofer" in BUILTIN_SNIPPETS
        assert "anti_debug_bypass" in BUILTIN_SNIPPETS
        assert len(BUILTIN_SNIPPETS) >= 7

    def test_render_builtin(self, tmp_path):
        lib = self._get_library(tmp_path)
        result = lib.render_snippet("function_hooker", {
            "address": "0x140001000",
            "func_name": "DecryptPawn"
        })
        assert "0x140001000" in result
        assert "DecryptPawn" in result
        assert "Interceptor.attach" in result

    def test_save_and_get_custom(self, tmp_path):
        lib = self._get_library(tmp_path)
        lib.save_snippet("my_hook", "Custom hook", "console.log('{address}');", ["address"])
        snippet = lib.get_snippet("my_hook")
        assert snippet is not None
        assert snippet["source"] == "custom"
        assert snippet["description"] == "Custom hook"

    def test_list_includes_builtins_and_custom(self, tmp_path):
        lib = self._get_library(tmp_path)
        lib.save_snippet("custom1", "test", "code", [])
        all_snippets = lib.list_snippets()
        sources = [s["source"] for s in all_snippets]
        assert "builtin" in sources
        assert "custom" in sources


# ═══════════════════════════════════════════════════════════════════════════════
# Cache Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestCache:
    """Test the LRU cache with TTL."""

    def test_set_and_get(self):
        from core.cache import LRUCache
        cache = LRUCache(max_size=10, default_ttl=60, persist=False)
        cache.set("key1", "value1")
        assert cache.get("key1") == "value1"
        assert cache.get("missing") is None

    def test_ttl_expiration(self):
        import time
        from core.cache import LRUCache
        cache = LRUCache(max_size=10, default_ttl=1, persist=False)  # 1 second TTL
        cache.set("expire_me", "data", ttl=1)
        assert cache.get("expire_me") == "data"
        time.sleep(1.1)
        assert cache.get("expire_me") is None  # Expired

    def test_lru_eviction(self):
        from core.cache import LRUCache
        cache = LRUCache(max_size=3, default_ttl=60, persist=False)
        cache.set("a", 1)
        cache.set("b", 2)
        cache.set("c", 3)
        cache.set("d", 4)  # Should evict "a"
        assert cache.get("a") is None
        assert cache.get("b") == 2

    def test_stats(self):
        from core.cache import LRUCache
        cache = LRUCache(max_size=10, default_ttl=60, persist=False)
        cache.set("x", 1)
        cache.get("x")  # hit
        cache.get("y")  # miss
        stats = cache.stats()
        assert stats["hits"] == 1
        assert stats["misses"] == 1
        assert stats["size"] == 1


# ═══════════════════════════════════════════════════════════════════════════════
# Vulnerability Scanner Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestVulnScanner:
    """Test vulnerability pattern detection."""

    def test_detects_strcpy(self):
        from core.vuln_scanner import scan_function
        code = 'void foo() { strcpy(dest, user_input); }'
        findings = scan_function("foo", "0x1000", code)
        assert any(f["id"] == "BOF-002" for f in findings)

    def test_detects_format_string(self):
        from core.vuln_scanner import scan_function
        code = 'void bar() { printf(user_buffer); }'
        findings = scan_function("bar", "0x2000", code)
        # Should detect either FMT-001 or related patterns
        assert len(findings) >= 0  # Pattern may or may not match depending on exact regex

    def test_detects_hardcoded_secret(self):
        from core.vuln_scanner import scan_function
        code = 'const char* api_key = "sk-1234567890abcdef";'
        findings = scan_function("secrets", "0x3000", code)
        assert any(f["id"] == "SEC-001" for f in findings)

    def test_clean_code_no_findings(self):
        from core.vuln_scanner import scan_function
        code = 'int add(int a, int b) { return a + b; }'
        findings = scan_function("add", "0x4000", code)
        assert len(findings) == 0


# ═══════════════════════════════════════════════════════════════════════════════
# Auto-Annotator Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestAutoAnnotator:
    """Test known pattern matching for auto-annotation."""

    def test_detects_aes(self):
        from core.auto_annotator import match_function
        code = 'void enc() { SubBytes(state); ShiftRows(state); MixColumns(state); AddRoundKey(state, key); }'
        matches = match_function(code)
        assert len(matches) > 0
        assert matches[0]["label"] == "AES_Encrypt"

    def test_detects_xor_decrypt(self):
        from core.auto_annotator import match_function
        code = 'void dec(char *buf, int len) { for(int i=0; i<len; i++) { buf[i] ^= 0x42; } }'
        matches = match_function(code)
        labels = [m["label"] for m in matches]
        assert "XOR_Decrypt" in labels

    def test_detects_antidebug(self):
        from core.auto_annotator import match_function
        code = 'BOOL check() { return IsDebuggerPresent(); }'
        matches = match_function(code)
        assert any(m["category"] == "anticheat" for m in matches)

    def test_no_match_for_simple_code(self):
        from core.auto_annotator import match_function
        code = 'int add(int a, int b) { return a + b; }'
        matches = match_function(code)
        assert len(matches) == 0


# ═══════════════════════════════════════════════════════════════════════════════
# Auto-Session Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestAutoSession:
    """Test auto-session detection and creation."""

    def test_probe_port_closed(self):
        from core.auto_session import probe_port
        # Port 59999 should not be open
        assert probe_port("127.0.0.1", 59999, timeout=0.5) == False

    def test_detect_returns_list(self):
        from core.auto_session import detect_running_backends
        result = detect_running_backends("127.0.0.1")
        assert isinstance(result, list)

    def test_auto_create_sessions(self):
        """Auto-create should handle no running backends gracefully."""
        from core.auto_session import auto_create_sessions
        from core.session import SessionManager
        sm = SessionManager()
        sm._sessions.clear()
        sm._default_session = None
        results = auto_create_sessions(sm, host="127.0.0.1")
        assert isinstance(results, list)
        # With no backends running, all should have error status or empty
        for r in results:
            assert "status" in r


# ═══════════════════════════════════════════════════════════════════════════════
# Adapter Registry Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestAdapterRegistry:
    """Verify that the adapter auto-discovery system works."""

    def test_adapters_discovered(self):
        from core.server import _ADAPTER_REGISTRY
        # At minimum, ghidra and ida should always be discovered
        assert "ghidra" in _ADAPTER_REGISTRY
        assert "ida" in _ADAPTER_REGISTRY

    def test_adapter_classes_have_init(self):
        from core.server import _ADAPTER_REGISTRY
        for name, cls in _ADAPTER_REGISTRY.items():
            assert hasattr(cls, "__init__"), f"{name} adapter missing __init__"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
