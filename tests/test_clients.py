"""Tests for core.clients — the universal MCP-client registry and injector."""
import sys
import os
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core import clients


BLOCK = {"command": "python", "args": ["main.py"]}


class TestRegistry:
    def test_registry_nonempty(self):
        cs = clients.iter_clients()
        assert len(cs) >= 15

    def test_every_client_has_known_schema(self):
        for c in clients.iter_clients():
            assert c.schema in clients.TRANSFORMS

    def test_every_client_has_paths(self):
        for c in clients.iter_clients():
            assert c.paths, f"{c.name} has no paths"


class TestTransforms:
    def test_nested(self):
        cfg = {}
        clients.TRANSFORMS["nested"](cfg, BLOCK)
        assert cfg["mcpServers"]["nexusre-mcp"] == BLOCK

    def test_vscode_servers_adds_type(self):
        cfg = {}
        clients.TRANSFORMS["vscode_servers"](cfg, BLOCK)
        entry = cfg["servers"]["nexusre-mcp"]
        assert entry["type"] == "stdio"
        assert entry["command"] == "python"

    def test_zed_shape(self):
        cfg = {}
        clients.TRANSFORMS["zed"](cfg, BLOCK)
        entry = cfg["context_servers"]["nexusre-mcp"]
        assert entry["command"]["path"] == "python"
        assert entry["command"]["args"] == ["main.py"]

    def test_vscode_settings_nested(self):
        cfg = {}
        clients.TRANSFORMS["vscode_settings"](cfg, BLOCK)
        assert cfg["mcp"]["servers"]["nexusre-mcp"]["type"] == "stdio"


class TestInjection:
    def test_creates_file(self, tmp_path):
        p = str(tmp_path / "mcp.json")
        c = clients.Client(name="T", schema="nested", paths=[p])
        results = clients.inject_server(c, BLOCK, only_if_detected=False)
        assert results[0]["status"] == "installed"
        cfg = json.load(open(p))
        assert "nexusre-mcp" in cfg["mcpServers"]

    def test_idempotent(self, tmp_path):
        p = str(tmp_path / "mcp.json")
        c = clients.Client(name="T", schema="nested", paths=[p])
        clients.inject_server(c, BLOCK, only_if_detected=False)
        second = clients.inject_server(c, BLOCK, only_if_detected=False)
        assert second[0]["status"] == "already"

    def test_preserves_other_servers(self, tmp_path):
        p = str(tmp_path / "mcp.json")
        json.dump({"mcpServers": {"other": {"command": "x"}}, "foo": 1}, open(p, "w"))
        c = clients.Client(name="T", schema="nested", paths=[p])
        clients.inject_server(c, BLOCK, only_if_detected=False)
        cfg = json.load(open(p))
        assert "other" in cfg["mcpServers"]
        assert "nexusre-mcp" in cfg["mcpServers"]
        assert cfg["foo"] == 1

    def test_skips_undetected(self, tmp_path):
        p = str(tmp_path / "does_not_exist" / "mcp.json")
        c = clients.Client(name="T", schema="nested", paths=[p], detect_dirs=[])
        results = clients.inject_server(c, BLOCK, only_if_detected=True)
        assert results[0]["status"] == "skipped-not-detected"
        assert not os.path.exists(p)

    def test_survives_corrupt_existing(self, tmp_path):
        p = str(tmp_path / "mcp.json")
        open(p, "w").write("{not valid json")
        c = clients.Client(name="T", schema="nested", paths=[p])
        results = clients.inject_server(c, BLOCK, only_if_detected=False)
        assert results[0]["status"] == "installed"
        cfg = json.load(open(p))
        assert "nexusre-mcp" in cfg["mcpServers"]
