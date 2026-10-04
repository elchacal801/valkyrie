"""
Tests for mcp-server/tools/registry.py (RECmd-backed registry reading).
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "mcp-server"))


class TestCheckPersistence:

    def test_check_persistence_without_parser_fails_loudly(self, monkeypatch, tmp_path):
        from tools import registry
        hive = tmp_path / "SOFTWARE"
        hive.write_bytes(b"regf")
        monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
        result = registry.check_persistence(str(hive), "software")
        assert result["status"] == "error"
        assert "cannot be concluded" in result["error"]

    def test_check_persistence_partial_failure_marks_unknown(self, monkeypatch, tmp_path):
        from tools import registry
        hive = tmp_path / "NTUSER.DAT"
        hive.write_bytes(b"regf")
        calls = {"n": 0}

        def fake_get(hive_path, key_path, case_dir=None):
            calls["n"] += 1
            if calls["n"] == 1:
                return {"status": "error", "error": "boom", "data": None, "execution_id": "EXEC-1"}
            return {"status": "success", "data": {"entries": []}, "execution_id": f"EXEC-{calls['n']}"}

        monkeypatch.setattr(registry, "get_registry_key", fake_get)
        result = registry.check_persistence(str(hive), "ntuser")
        assert result["status"] == "success"
        assert result["data"]["keys_failed"] == 1
        assert result["data"]["persistence_locations"][0]["found"] is None
        assert result["execution_id"] == "EXEC-1"

