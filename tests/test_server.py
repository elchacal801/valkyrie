"""
Integration tests for the MCP server dispatch layer and evidence guardrails.

These exercise the real `handle_tool_call` routing and the architectural
write-protection — without requiring any forensic binaries to be installed.
"""

import asyncio
import hashlib
import json
import sys
from pathlib import Path

import pytest

MCP_DIR = str(Path(__file__).parent.parent / "mcp-server")
sys.path.insert(0, MCP_DIR)

pytest.importorskip("mcp", reason="mcp package not installed")

import server  # noqa: E402
import denylist  # noqa: E402

SAMPLE = Path(__file__).parent.parent / "eval" / "datasets" / "entra-azure-sample.json"

EXPECTED_TOOLS = {
    "get_partition_layout", "list_files", "extract_file", "generate_timeline",
    "extract_mft", "analyze_memory", "dump_process_memory", "get_registry_key",
    "check_persistence", "scan_yara", "extract_strings", "analyze_cloud_logs",
}


def _call(name, args):
    return json.loads(asyncio.run(server.handle_tool_call(name, args)))


class TestToolRegistry:

    def test_all_tools_registered(self):
        names = {t.name for t in server.TOOLS}
        assert EXPECTED_TOOLS <= names, f"missing: {EXPECTED_TOOLS - names}"

    def test_every_tool_has_schema(self):
        for t in server.TOOLS:
            assert t.inputSchema.get("type") == "object"
            assert "properties" in t.inputSchema


class TestDispatch:

    def test_unknown_tool_errors(self):
        result = _call("does_not_exist", {})
        assert result["status"] == "error"
        assert "unknown tool" in result["error"].lower()

    def test_missing_evidence_file_errors(self):
        result = _call("get_partition_layout", {"image_path": "/nope/disk.E01"})
        assert result["status"] == "error"
        assert "not found" in result["error"].lower()

    def test_cloud_dispatch_end_to_end(self):
        """analyze_cloud_logs runs fully through dispatch — no binaries needed."""
        result = _call("analyze_cloud_logs", {"log_path": str(SAMPLE)})
        assert result["status"] == "success"
        assert result["execution_id"].startswith("EXEC-")
        assert result["data"]["total_findings"] >= 8

    def test_cloud_hash_is_reverifiable_from_logs_raw(self, tmp_path, monkeypatch):
        """With a case directory, the bytes analyze_cloud_logs hashed are kept
        under logs/raw/<execution_id>.out and match the audit-log hash."""
        case = tmp_path / "case"
        monkeypatch.setattr(server, "CASE_DIR", str(case))
        result = _call("analyze_cloud_logs", {"log_path": str(SAMPLE)})
        assert result["status"] == "success"
        exec_id = result["execution_id"]
        entries = [json.loads(line) for line in
                   (case / "logs" / "tool-execution.jsonl").read_text().splitlines()]
        entry = next(e for e in entries if e["execution_id"] == exec_id)
        raw = (case / "logs" / "raw" / f"{exec_id}.out").read_bytes()
        assert hashlib.sha256(raw).hexdigest() == entry["output_sha256"] == result["output_sha256"]
        assert entry["output_length"] == len(raw)


class TestToolDescriptions:
    """Descriptions are what the model reads: they must match the code."""

    @staticmethod
    def _desc(name):
        return next(t for t in server.TOOLS if t.name == name).description

    def test_extract_file_has_no_size_cap_claim(self):
        desc = self._desc("extract_file")
        assert "no size limit" in desc and "50 MB" not in desc
        assert "no size limit" in self._desc("extract_mft")

    def test_analyze_memory_documents_jsonl_and_timeliner(self):
        desc = self._desc("analyze_memory")
        assert "JSON Lines" in desc and "raw_output_truncated" in desc and "timeliner" in desc
        schema = next(t for t in server.TOOLS if t.name == "analyze_memory").inputSchema
        from tools.memory import PLUGIN_OPTIONS
        extra_desc = schema["properties"]["extra_args"]["description"]
        for options in PLUGIN_OPTIONS.values():
            for opt in options:
                assert opt in extra_desc

    def test_extract_strings_documents_category_fields(self):
        desc = self._desc("extract_strings")
        for field in ("category_totals", "categories_truncated", "recovered_strings"):
            assert field in desc
        from tools.scanner import MAX_PER_CATEGORY
        assert f"at most {MAX_PER_CATEGORY}" in desc

    def test_list_files_documents_path_semantics(self):
        desc = self._desc("list_files")
        assert "path_found" in desc and "drive letter" in desc and "realloc" in desc

    def test_registry_and_timeline_descriptions_state_their_semantics(self):
        reg = self._desc("get_registry_key")
        for text in ("relative to the hive's root", "ControlSet00N", "key_present=false",
                     "absence_reliable", "500 keys", "value_name"):
            assert text in reg
        persist = self._desc("check_persistence")
        assert "found: true" in persist and "null" in persist and "Select\\Current" in persist
        for tool in ("generate_timeline", "extract_mft"):
            assert "inclusive whole days" in self._desc(tool)
            assert "audit entry of the CSV" in self._desc(tool)
        assert "sidecar" in self._desc("generate_timeline")
        assert "127.x.x.x" in self._desc("extract_strings")

    def test_get_registry_key_passes_value_name(self, monkeypatch):
        seen = {}

        def fake(**kwargs):
            seen.update(kwargs)
            return {"status": "success", "data": {}}

        monkeypatch.setattr(server.registry, "get_registry_key", fake)
        schema = next(t for t in server.TOOLS if t.name == "get_registry_key").inputSchema
        assert "value_name" in schema["properties"]
        _call("get_registry_key", {"hive_path": "SYSTEM", "key_path": "Select", "value_name": "Current"})
        assert seen["value_name"] == "Current"


class TestEvidenceGuardrail:

    def test_extract_file_blocked_to_evidence_dir(self, tmp_path):
        """Architectural write-protection: extraction into a registered evidence
        directory is refused before any tool runs."""
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\x00")
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        denylist.register_evidence_path(str(evidence))
        try:
            result = _call("extract_file", {
                "image_path": str(img), "inode": 5,
                "output_dir": str(evidence), "output_name": "x.bin",
            })
            assert result["status"] == "error"
            assert "protect" in result["error"].lower() or "evidence" in result["error"].lower()
            assert not (evidence / "x.bin").exists()
        finally:
            denylist.BLOCKED_WRITE_PATHS.discard(str(evidence))
