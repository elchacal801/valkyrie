"""
Integration tests for the MCP server dispatch layer and evidence guardrails.

These exercise the real `handle_tool_call` routing and the architectural
write-protection — without requiring any forensic binaries to be installed.
"""

import asyncio
import hashlib
import json
import os
import subprocess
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

    def test_missing_evidence_file_errors(self, server_case):
        result = _call("get_partition_layout", {"image_path": "/nope/disk.E01"})
        assert result["status"] == "error"
        assert "not found" in result["error"].lower()

    def test_cloud_dispatch_end_to_end(self, server_case):
        """analyze_cloud_logs runs fully through dispatch — no binaries needed."""
        result = _call("analyze_cloud_logs", {"log_path": str(SAMPLE)})
        assert result["status"] == "success"
        assert result["execution_id"].startswith("EXEC-")
        assert result["data"]["total_findings"] >= 8

    def test_cloud_hash_is_reverifiable_from_logs_raw(self, server_case):
        """The bytes analyze_cloud_logs hashed are kept under
        logs/raw/<execution_id>.out and match the audit-log hash."""
        case = server_case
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

    def test_get_registry_key_passes_value_name(self, monkeypatch, server_case):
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

    def test_extract_file_blocked_to_evidence_dir(self, tmp_path, server_case):
        """Architectural write-protection: extraction into the evidence directory
        the server was configured with is refused before any tool runs."""
        img = tmp_path / "disk.raw"
        img.write_bytes(b"\x00")
        evidence = server_case / "evidence"
        result = _call("extract_file", {
            "image_path": str(img), "inode": 5,
            "output_dir": str(evidence), "output_name": "x.bin",
        })
        assert result["status"] == "error"
        assert "protect" in result["error"].lower() or "evidence" in result["error"].lower()
        assert not (evidence / "x.bin").exists()


# Each tool's handler, and arguments that would reach it.
TOOL_HANDLERS = {
    "get_partition_layout": ("disk", {"image_path": "/x/disk.E01"}),
    "list_files": ("disk", {"image_path": "/x/disk.E01"}),
    "extract_file": ("disk", {"image_path": "/x/disk.E01", "inode": 5, "output_dir": "/tmp/o",
                              "output_name": "f"}),
    "generate_timeline": ("timeline", {"image_path": "/x/disk.E01", "output_dir": "/tmp/o"}),
    "extract_mft": ("timeline", {"image_path": "/x/MFT", "output_dir": "/tmp/o"}),
    "analyze_memory": ("memory", {"dump_path": "/x/mem.raw", "plugin": "pslist"}),
    "dump_process_memory": ("memory", {"dump_path": "/x/mem.raw", "pid": 4, "output_dir": "/tmp/o"}),
    "get_registry_key": ("registry", {"hive_path": "/x/SOFTWARE", "key_path": "Microsoft"}),
    "check_persistence": ("registry", {"hive_path": "/x/SOFTWARE", "hive_type": "software"}),
    "scan_yara": ("scanner", {"target_path": "/x/f", "rules_path": "/x/r.yar"}),
    "extract_strings": ("scanner", {"file_path": "/x/f"}),
    "analyze_cloud_logs": ("cloud", {"log_path": "/x/signin.json"}),
}

# Imports server and calls one tool the way Claude Code's call would arrive, in a
# fresh process whose environment the test controls.
_SERVER_PROBE = (
    "import asyncio, json, sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "import server, denylist\n"
    "out = json.loads(asyncio.run(server.handle_tool_call('analyze_cloud_logs', {'log_path': sys.argv[2]})))\n"
    "print(json.dumps({'result': out, 'guarded': sorted(denylist.BLOCKED_WRITE_PATHS)}))\n"
)


def _probe_server_process(cwd, env):
    run_env = {k: v for k, v in os.environ.items() if not k.startswith("VALKYRIE_")}
    run_env.update(env)
    proc = subprocess.run([sys.executable, "-c", _SERVER_PROBE, MCP_DIR, str(SAMPLE)],
                          capture_output=True, text=True, env=run_env, cwd=cwd, timeout=120)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


class TestConfigurationGuard:
    """The server never runs a tool without its evidence write guard and its
    audit log: with VALKYRIE_CASE_DIR or VALKYRIE_EVIDENCE_PATH unset, empty or
    unusable, every tool call is refused with an error naming the variable."""

    @pytest.fixture
    def ran(self, monkeypatch):
        calls = []
        for tool, (module, _) in TOOL_HANDLERS.items():
            monkeypatch.setattr(getattr(server, module), tool,
                                lambda *a, _tool=tool, **k: calls.append(_tool) or {"status": "success"})
        return calls

    def test_handler_table_covers_every_tool(self):
        assert set(TOOL_HANDLERS) == {t.name for t in server.TOOLS}

    def test_configured_case_reaches_the_handler(self, server_case, ran):
        assert _call("analyze_cloud_logs", TOOL_HANDLERS["analyze_cloud_logs"][1])["status"] == "success"
        assert ran == ["analyze_cloud_logs"]

    @pytest.mark.parametrize("case_set,evidence_set,named", [
        (False, False, ["VALKYRIE_CASE_DIR and VALKYRIE_EVIDENCE_PATH are not set"]),
        (True, False, ["VALKYRIE_EVIDENCE_PATH is not set"]),
        (False, True, ["VALKYRIE_CASE_DIR is not set"]),
    ], ids=["both-unset", "evidence-unset", "case-unset"])
    @pytest.mark.parametrize("tool", sorted(TOOL_HANDLERS))
    def test_every_tool_is_refused_when_a_variable_is_unset(
            self, tmp_path, monkeypatch, ran, tool, case_set, evidence_set, named):
        case = tmp_path / "case"
        (case / "evidence").mkdir(parents=True)
        monkeypatch.setattr(server, "CASE_DIR", str(case) if case_set else "")
        monkeypatch.setattr(server, "EVIDENCE_PATH", str(case / "evidence") if evidence_set else "  ")

        result = _call(tool, TOOL_HANDLERS[tool][1])

        assert result["status"] == "error" and result["configuration_error"] is True
        for text in named:
            assert text in result["error"]
        assert "refuse to run" in result["error"] and "export" in result["error"]
        assert ran == []
        assert not (case / "logs").exists()

    @pytest.mark.parametrize("case_dir,evidence,expected", [
        ("{tmp}/no-such-case", "{tmp}/ev", "VALKYRIE_CASE_DIR='{tmp}/no-such-case' is not an existing directory"),
        ("case", "{tmp}/ev", "VALKYRIE_CASE_DIR='case' is not an absolute path"),
        ("{tmp}/case", "{tmp}/no-such-evidence", "entry '{tmp}/no-such-evidence' does not exist"),
        ("{tmp}/case", "ev", "VALKYRIE_EVIDENCE_PATH entry 'ev' is not an absolute path"),
        ("{tmp}/case", "{tmp}/ev" + os.pathsep + "{tmp}/not-mounted", "entry '{tmp}/not-mounted' does not exist"),
        ("{tmp}/ev/case", "{tmp}/ev", "is inside the evidence path '{tmp}/ev'"),
        ("{tmp}/case", "{tmp}/case", "is inside the evidence path '{tmp}/case'"),
    ], ids=["case-missing", "case-relative", "evidence-missing", "evidence-relative",
            "one-of-two-evidence-paths-missing", "case-in-evidence", "case-is-evidence"])
    def test_unusable_paths_are_refused(self, tmp_path, monkeypatch, ran, case_dir, evidence, expected):
        (tmp_path / "case").mkdir()
        (tmp_path / "ev" / "case").mkdir(parents=True)
        monkeypatch.setattr(server, "CASE_DIR", case_dir.format(tmp=tmp_path))
        monkeypatch.setattr(server, "EVIDENCE_PATH", evidence.format(tmp=tmp_path))

        result = _call("analyze_cloud_logs", TOOL_HANDLERS["analyze_cloud_logs"][1])

        assert result["status"] == "error" and result["configuration_error"] is True
        assert expected.format(tmp=tmp_path) in result["error"]
        assert ran == []

    def test_evidence_path_of_separators_only_is_unset(self, server_case, monkeypatch, ran):
        """<case>/evidence alone never stands in for VALKYRIE_EVIDENCE_PATH."""
        monkeypatch.setattr(server, "EVIDENCE_PATH", f" {os.pathsep} ")
        result = _call("analyze_cloud_logs", TOOL_HANDLERS["analyze_cloud_logs"][1])
        assert result["status"] == "error" and "VALKYRIE_EVIDENCE_PATH is not set" in result["error"]
        assert ran == []

    def test_every_evidence_path_and_the_case_evidence_folder_are_protected(self, tmp_path, monkeypatch):
        case = tmp_path / "case"
        (case / "evidence").mkdir(parents=True)
        mounts = [tmp_path / "mnt" / "disk", tmp_path / "mnt" / "mem"]
        for mount in mounts:
            mount.mkdir(parents=True)
        monkeypatch.setattr(server, "CASE_DIR", str(case))
        monkeypatch.setattr(server, "EVIDENCE_PATH", os.pathsep.join(map(str, mounts)))

        assert server.require_configuration() == (str(case), None)
        for root in mounts + [case / "evidence"]:
            assert denylist.check_write_path(str(root / "out.bin"))
        assert denylist.check_write_path(str(case / "analysis" / "out.bin")) is None

    def test_a_case_directory_gone_after_startup_stops_the_tools(self, server_case, tmp_path, ran):
        server_case.rename(tmp_path / "moved")
        result = _call("analyze_cloud_logs", TOOL_HANDLERS["analyze_cloud_logs"][1])
        assert result["status"] == "error" and "is not an existing directory" in result["error"]
        assert ran == []

    def test_a_valid_case_opens_the_audit_log_before_any_tool_runs(self, server_case, monkeypatch):
        log = server_case / "logs" / "tool-execution.jsonl"
        seen = []
        monkeypatch.setattr(server.cloud, "analyze_cloud_logs",
                            lambda *a, **k: seen.append(log.is_file()) or {"status": "success"})
        assert _call("analyze_cloud_logs", TOOL_HANDLERS["analyze_cloud_logs"][1])["status"] == "success"
        assert seen == [True] and log.read_text() == ""  # created empty; the tool's own run writes the entries

    @pytest.mark.parametrize("tool", ["extract_strings", "dump_process_memory", "analyze_cloud_logs"])
    def test_a_logs_folder_that_is_a_file_refuses_tools_before_they_run(self, server_case, ran, tool):
        """The audit log could not be written, so a tool that ran would leave its
        side effects (a process dump, say) with no audit entry behind them."""
        (server_case / "logs").write_text("not a folder")
        result = _call(tool, TOOL_HANDLERS[tool][1])
        assert result["status"] == "error" and result["configuration_error"] is True
        assert "cannot be opened for appending" in result["error"] and "tool-execution.jsonl" in result["error"]
        assert ran == []

    @pytest.mark.parametrize("target", ["elsewhere.jsonl", "evidence/elsewhere.jsonl"])
    def test_an_audit_log_that_is_a_symlink_refuses_tools(self, server_case, ran, target):
        (server_case / "logs").mkdir()
        (server_case / target).write_text("")
        (server_case / "logs" / "tool-execution.jsonl").symlink_to(server_case / target)
        result = _call("analyze_cloud_logs", TOOL_HANDLERS["analyze_cloud_logs"][1])
        assert result["status"] == "error" and "cannot be opened for appending" in result["error"]
        assert ran == [] and (server_case / target).read_text() == ""

    def test_an_audit_log_with_a_second_hard_link_refuses_tools(self, server_case, ran):
        (server_case / "logs").mkdir()
        (server_case / "logs" / "tool-execution.jsonl").write_text("")
        os.link(server_case / "logs" / "tool-execution.jsonl", server_case / "evidence" / "copy.jsonl")
        result = _call("analyze_cloud_logs", TOOL_HANDLERS["analyze_cloud_logs"][1])
        assert result["status"] == "error" and "cannot be opened for appending" in result["error"]
        assert ran == []

    @pytest.mark.parametrize("evidence", ["logs", "logs/raw", "logs-link"])
    def test_evidence_overlapping_the_log_folder_is_refused(self, server_case, monkeypatch, ran, evidence):
        """VALKYRIE_EVIDENCE_PATH=<case>/logs is not the case folder itself, but the
        audit log would be written inside the evidence."""
        (server_case / "logs" / "raw").mkdir(parents=True)
        (server_case / "logs-link").symlink_to(server_case / "logs")
        monkeypatch.setattr(server, "EVIDENCE_PATH", str(server_case / evidence))
        result = _call("extract_strings", TOOL_HANDLERS["extract_strings"][1])
        assert result["status"] == "error" and result["configuration_error"] is True
        assert "overlap" in result["error"] and "outside the evidence" in result["error"]
        assert ran == [] and not (server_case / "logs" / "tool-execution.jsonl").exists()

    @pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
    def test_an_unwritable_case_directory_refuses_tools(self, server_case, ran):
        server_case.chmod(0o555)
        try:
            result = _call("analyze_cloud_logs", TOOL_HANDLERS["analyze_cloud_logs"][1])
        finally:
            server_case.chmod(0o755)
        assert result["status"] == "error" and "cannot be opened for appending" in result["error"]
        assert ran == []

    def test_blank_evidence_path_cannot_be_registered(self):
        with pytest.raises(ValueError):
            denylist.register_evidence_path("  ")

    @pytest.mark.parametrize("env", [
        {},
        {"VALKYRIE_CASE_DIR": "", "VALKYRIE_EVIDENCE_PATH": ""},  # what .mcp.json's "${VAR:-}" passes
    ], ids=["unset", "empty"])
    def test_server_process_started_without_the_variables_refuses_tools(self, tmp_path, env):
        """The real startup path: server.py reads both variables from its environment."""
        report = _probe_server_process(tmp_path, env)
        assert report["result"]["status"] == "error" and report["result"]["configuration_error"] is True
        assert "VALKYRIE_CASE_DIR and VALKYRIE_EVIDENCE_PATH are not set" in report["result"]["error"]
        assert report["guarded"] == []
        assert list(tmp_path.iterdir()) == []  # nothing written, no audit log anywhere

    def test_server_process_started_with_a_case_runs_tools_audited_and_guarded(self, tmp_path):
        case = tmp_path / "case"
        (case / "evidence").mkdir(parents=True)
        report = _probe_server_process(tmp_path, {"VALKYRIE_CASE_DIR": str(case),
                                                  "VALKYRIE_EVIDENCE_PATH": str(case / "evidence")})
        assert report["result"]["status"] == "success", report["result"].get("error")
        assert report["guarded"] == [str(case / "evidence")]
        entries = [json.loads(line) for line in (case / "logs" / "tool-execution.jsonl").read_text().splitlines()]
        assert [e["execution_id"] for e in entries] == [report["result"]["execution_id"]]
