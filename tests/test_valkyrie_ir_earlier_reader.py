"""An earlier valkyrie-ir refuses a v0.3.0 Microsoft 365 case and changes nothing.

The test runs only when VALKYRIE_EARLIER_READER names the valkyrie-ir executable of an earlier build (CI installs
0.2.0.dev1 at 047ffab, the first commit on master with the reader check; 0.2.0.dev1 at 99c7a23 has none). Without
it the test is skipped.

Fixtures: synthetic, the same as tests/test_valkyrie_ir_reader_check.py: its activity case, with case.json restated
the way K3 says v0.3.0 writes a Microsoft 365 case.
"""

import os
import subprocess

import pytest

from tests.test_valkyrie_ir_reader_check import (COMMANDS, _commands, _copy, _restate, _tree, _v030_case,  # noqa: F401
                                                 built)

READER = os.environ.get("VALKYRIE_EARLIER_READER")

pytestmark = pytest.mark.skipif(not READER, reason="VALKYRIE_EARLIER_READER names no earlier valkyrie-ir")


@pytest.mark.parametrize("command", COMMANDS)
def test_an_earlier_reader_refuses_a_v030_case_and_changes_nothing(built, tmp_path, command):
    root = _copy(built, tmp_path)
    _restate(root, _v030_case)
    (root / "logs" / ".valkyrie.lock").unlink(missing_ok=True)
    before = _tree(root)
    env = {k: v for k, v in os.environ.items() if k not in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY")}
    proc = subprocess.run([READER, *_commands(root)[command]], capture_output=True, text=True, env=env,
                          stdin=subprocess.DEVNULL, timeout=120)
    assert proc.returncode == 3, (proc.returncode, proc.stderr[-2000:])
    assert "this case needs" in proc.stderr and "Nothing was changed" in proc.stderr, proc.stderr[-2000:]
    assert _tree(root) == before


@pytest.mark.parametrize("argv", [["verify"], ["sendgrid", "report"], ["case", "repair"], ["evidence"]])
def test_an_earlier_reader_refuses_a_case_of_a_real_m365_ual_intake(tmp_path, argv):
    """A case this version wrote by intaking a Unified Audit Log CSV (schema-derived, tests/m365_ual_fixtures.py)."""
    from tests import m365_ual_fixtures as fx
    from valkyrie_ir.cli import main
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    f = root / "evidence" / "ual.csv"
    f.write_bytes(fx.csv_bytes(fx.SUAL_HEADER, fx.session(3)))
    f.chmod(0o444)
    assert main(["intake", str(root), str(f), "--source", "m365-ual"]) == 0
    (root / "logs" / ".valkyrie.lock").unlink(missing_ok=True)
    before = _tree(root)
    cmd = ["evidence", "annotate", str(root), "1", "--note", "x"] if argv[0] == "evidence" else argv + [str(root)]
    proc = subprocess.run([READER, *cmd], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    assert proc.returncode == 3, (proc.returncode, proc.stderr[-2000:])
    assert "this case needs valkyrie-ir 0.3.0 or later" in proc.stderr and "Nothing was changed" in proc.stderr
    assert _tree(root) == before


@pytest.mark.parametrize("argv", [["verify"], ["sendgrid", "report"], ["evidence"]])
def test_an_earlier_reader_refuses_a_case_of_a_real_message_trace_intake(tmp_path, argv):
    """A case this version wrote by intaking an EAC Enhanced summary report (schema-derived,
    tests/m365_trace_fixtures.py)."""
    from tests import m365_trace_fixtures as fx
    from valkyrie_ir.cli import main
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    f = root / "evidence" / "trace.csv"
    f.write_bytes(fx.csv_bytes(fx.rows(3)))
    f.chmod(0o444)
    assert main(["intake", str(root), str(f), "--source", "exo-message-trace"]) in (0, 1)
    (root / "logs" / ".valkyrie.lock").unlink(missing_ok=True)
    before = _tree(root)
    cmd = ["evidence", "annotate", str(root), "1", "--note", "x"] if argv[0] == "evidence" else argv + [str(root)]
    proc = subprocess.run([READER, *cmd], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    assert proc.returncode == 3, (proc.returncode, proc.stderr[-2000:])
    assert "this case needs valkyrie-ir 0.3.0 or later" in proc.stderr and "Nothing was changed" in proc.stderr
    assert _tree(root) == before


@pytest.mark.parametrize("source", ["entra-signins", "entra-audit", "recognized"])
@pytest.mark.parametrize("argv", [["verify"], ["sendgrid", "report"], ["evidence"]])
def test_an_earlier_reader_refuses_a_case_of_a_real_entra_intake(tmp_path, argv, source):
    """A case this version wrote by intaking a Graph sign-in or directory audit list (schema-derived,
    tests/m365_entra_fixtures.py), or a file it recognized as Hawk output and did not parse."""
    from tests import m365_entra_fixtures as fx
    from valkyrie_ir.cli import main
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    if source == "recognized":
        (root / "evidence" / "Hawk_contoso_20261001_120000").mkdir()
        f = root / "evidence" / "Hawk_contoso_20261001_120000" / "RBAC_Changes.csv"
        f.write_bytes(b"RoleAssignment\r\nx\r\n")
        src = "m365-ual"
    else:
        resource = "signIns" if source == "entra-signins" else "directoryAudits"
        recs = [fx.signin_v1(0)] if source == "entra-signins" else [fx.audit_v1(0)]
        f = root / "evidence" / "list.json"
        f.write_bytes(fx.body_bytes(fx.body(recs, resource=resource)))
        src = source
    f.chmod(0o444)
    assert main(["intake", str(root), str(f), "--source", src]) in (0, 1)
    (root / "logs" / ".valkyrie.lock").unlink(missing_ok=True)
    before = _tree(root)
    cmd = ["evidence", "annotate", str(root), "1", "--note", "x"] if argv[0] == "evidence" else argv + [str(root)]
    proc = subprocess.run([READER, *cmd], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    assert proc.returncode == 3, (proc.returncode, proc.stderr[-2000:])
    assert "this case needs valkyrie-ir 0.3.0 or later" in proc.stderr and "Nothing was changed" in proc.stderr
    assert _tree(root) == before


@pytest.mark.parametrize("kind", ["graph", "cmdlet"])
@pytest.mark.parametrize("argv", [["verify"], ["sendgrid", "report"], ["evidence"]])
def test_an_earlier_reader_refuses_a_case_of_a_real_snapshot_intake(tmp_path, argv, kind):
    """A case this version wrote by intaking a coverage-input snapshot (schema-derived,
    tests/m365_snapshot_fixtures.py): a Graph subscribedSkus list, or Get-Mailbox output with its command line."""
    from tests import m365_snapshot_fixtures as fx
    from valkyrie_ir.cli import main
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    f = root / "evidence" / "snap"
    if kind == "graph":
        f.write_bytes(fx.body("subscribedSkus", [fx.sku(fx.SPB)]))
        line = ["--request", fx.request("subscribedSkus")]
    else:
        f.write_bytes(fx.csv_bytes([fx.mailbox(1)]))
        line = ["--command", fx.MAILBOX_ALL]
    f.chmod(0o444)
    assert main(["intake", str(root), str(f), "--source", "m365-snapshot", "--collected-utc",
                 "2026-11-02T10:00:00Z", *line]) in (0, 1)
    (root / "logs" / ".valkyrie.lock").unlink(missing_ok=True)
    before = _tree(root)
    cmd = ["evidence", "annotate", str(root), "1", "--note", "x"] if argv[0] == "evidence" else argv + [str(root)]
    proc = subprocess.run([READER, *cmd], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    assert proc.returncode == 3, (proc.returncode, proc.stderr[-2000:])
    assert "this case needs valkyrie-ir 0.3.0 or later" in proc.stderr and "Nothing was changed" in proc.stderr
    assert _tree(root) == before
