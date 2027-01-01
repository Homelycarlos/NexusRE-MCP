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
            assert c.schema in clients.TRANSFORMS or c.schema == clients.CODEX_TOML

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
        assert entry["command"] == "python"
        assert entry["args"] == ["main.py"]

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

    def test_never_overwrites_unparseable_config(self, tmp_path):
        p = tmp_path / "mcp.json"
        p.write_text("{not valid json")
        c = clients.Client(name="T", schema="nested", paths=[str(p)])
        results = clients.inject_server(c, BLOCK, only_if_detected=False)
        assert results[0]["status"].startswith("error:")
        assert p.read_text() == "{not valid json"

    def test_bom_and_backup(self, tmp_path):
        p = tmp_path / "mcp.json"
        original = b'\xef\xbb\xbf{"keep": "\xc3\xa9"}'
        p.write_bytes(original)
        c = clients.Client(name="T", schema="nested", paths=[str(p)])
        assert clients.inject_server(c, BLOCK)[0]["status"] == "installed"
        assert json.loads(p.read_text(encoding="utf-8"))["keep"] == "é"
        assert (tmp_path / ("mcp.json" + clients.BACKUP_SUFFIX)).read_bytes() == original

    def test_jsonc_round_trip_keeps_comments(self, tmp_path):
        p = tmp_path / "settings.json"
        original = '// my {settings}\n{\n  "url": "http://x", // why\n  "a": [1, 2,],\n}\n'
        p.write_text(original)
        c = clients.Client(name="T", schema="zed", paths=[str(p)])
        assert clients.inject_server(c, BLOCK)[0]["status"] == "installed"
        assert "// why" in p.read_text()
        assert clients.inject_server(c, BLOCK)[0]["status"] == "already"
        moved = {"command": "other", "args": []}
        assert clients.inject_server(c, moved)[0]["status"] == "installed"
        cfg, _ = clients._parse_json(p.read_text())
        assert cfg["context_servers"]["nexusre-mcp"]["command"] == "other"
        assert clients.remove_server(c)[0]["status"] == "removed"
        assert p.read_text() == original

    def test_codex_toml_round_trip(self, tmp_path):
        p = tmp_path / "config.toml"
        original = '# mine\nmodel = "x"\n\n[mcp_servers.other]\ncommand = "y"\n'
        p.write_text(original)
        c = clients.Client(name="T", schema=clients.CODEX_TOML, paths=[str(p)])
        block = {"command": r"C:\a b\python.exe", "args": ["C:\\Zoë\\main.py"]}
        assert clients.inject_server(c, block)[0]["status"] == "installed"
        assert clients.inject_server(c, block)[0]["status"] == "already"
        assert "Zoë" in p.read_text(encoding="utf-8")
        assert r'command = "C:\\a b\\python.exe"' in p.read_text(encoding="utf-8")
        assert clients.remove_server(c)[0]["status"] == "removed"
        assert p.read_text(encoding="utf-8") == original

    def test_remove_leaves_other_servers(self, tmp_path):
        p = tmp_path / "mcp.json"
        p.write_text('{"mcpServers": {"other": {"command": "x"}}, "foo": 1}')
        c = clients.Client(name="T", schema="nested", paths=[str(p)])
        clients.inject_server(c, BLOCK)
        assert clients.remove_server(c)[0]["status"] == "removed"
        assert json.loads(p.read_text()) == {"mcpServers": {"other": {"command": "x"}}, "foo": 1}


class TestPlugins:
    def test_install_and_remove(self, tmp_path, monkeypatch):
        from core import setup_scanner as ss
        monkeypatch.setenv("APPDATA", str(tmp_path))
        rc = tmp_path / "Hex-Rays" / "IDA Pro" / "idapythonrc.py"
        rc.parent.mkdir(parents=True)
        rc.write_text("print('mine')")
        tools = {"IDA Pro": {**ss._tool_registry()["IDA Pro"], "paths": [str(tmp_path)]}}
        errors = []
        assert ss.do_install_plugins(tools, silent=True, errors=errors) == 1 and not errors
        ss.do_install_plugins(tools, silent=True)
        assert rc.read_text().count(ss.IDA_HOOK) == 1
        assert ss.do_remove_plugins(tools) == 1
        assert rc.read_text().strip() == "print('mine')"
