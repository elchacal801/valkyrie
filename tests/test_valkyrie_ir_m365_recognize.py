"""Recognition of Hawk and DFIR-O365RC output (design Q11): recognized only, never parsed; role ``recognized`` with
the collector and the reason; hashed; no row. Fixtures: SYNTHETIC files whose names follow the output names the
tools' public repositories give (Hawk at commit a44536f, DFIR-O365RC README at commit 36eb281; see
valkyrie_ir/m365/recognize.py); their contents are schema-derived UAL CSV and Graph list bodies from the m365
fixture builders, so that only the name keeps a parser from reading them."""

import json
from pathlib import Path

import duckdb
import pytest

from tests import m365_entra_fixtures as efx
from tests import m365_ual_fixtures as fx
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import recognize


@pytest.mark.parametrize("path, tool", [
    ("evidence/Hawk_contoso_20261001_120000/Tenant/RBAC_Changes.csv", "hawk"),
    ("evidence/Hawk_contoso_20261001_120000/anything.csv", "hawk"),
    ("evidence/x/Hawk.log", "hawk"),
    ("evidence/x/HAWK.LOG", "hawk"),
    ("evidence/x/Hawk_Help.txt", "hawk"),
    ("evidence/x/_Investigate.txt", "hawk"),
    ("evidence/x/_Investigate_Risky_Users.csv", "hawk"),
    ("evidence/o/2026-10-01/UnifiedAuditLog_contoso.onmicrosoft.com_2026-10-01_08-00-00.json", "dfir-o365rc"),
    ("evidence/o/UnifiedAuditLogPurview_contoso.onmicrosoft.com_2026-10-01_08-00-00_15.json", "dfir-o365rc"),
    ("evidence/o/AADSigninLog_contoso.onmicrosoft.com_2026-10-01_08-00-00.json", "dfir-o365rc"),
    ("evidence/o/AADAuditLog_contoso.onmicrosoft.com_2026-10-01.json", "dfir-o365rc"),
    ("evidence/o/AADUsers_contoso.onmicrosoft.com.json", "dfir-o365rc"),
])
def test_output_names_of_the_tools_are_recognized(path, tool):
    found = recognize.recognize(path)
    assert found is not None and found[0] == tool
    assert "recognized only, never parsed" in found[1] and "commit" in found[1]
    assert "intake a copy under another name" in found[1] or "Hawk output folder" in found[1]


@pytest.mark.parametrize("path", [
    "evidence/ual.csv", "evidence/signins.json", "evidence/Hawk_contoso/RBAC_Changes_x.txt.bak",
    "evidence/MailItemsAccessedExport.csv", "evidence/Audit_Log_Full_.csv", "evidence/AADSigninLog.json",
    "evidence/azure_ad_signin/day.csv", "evidence/UnifiedAuditLog_x_2026-10-01.json",
    "evidence/azure_ad_signin/day.json",   # a folder name alone recognizes nothing
])
def test_other_names_are_not_recognized(path):
    assert recognize.recognize(path) is None


GENERIC = ["evidence/hawk/Audit_Log_Full_jo.csv", "evidence/x/Simple_MailItemsAccessed_jo.csv",
           "evidence/x/MailItemsAccessed.json", "evidence/x/EntraIDAuditLogs.CSV", "evidence/x/Message_Trace.csv",
           "evidence/x/TransportRules.xml"]


@pytest.mark.parametrize("path", GENERIC)
def test_a_generic_hawk_name_alone_is_not_recognized(path):
    """Decision Q29 (owner, M3 run 3): a generic Hawk prefix recognizes a file only next to Hawk.log or in a Hawk
    output folder; alone, the file goes to the parsers, with a note."""
    assert recognize.recognize(path) is None
    assert recognize.recognize(path, frozenset({"other.csv", "hawk.log.bak"})) is None
    note = recognize.generic_hawk_name(path)
    assert note is not None and "not recognized as Hawk output" in note


@pytest.mark.parametrize("path", GENERIC)
def test_a_generic_hawk_name_next_to_hawk_log_or_in_its_folder_is_recognized(path):
    found = recognize.recognize(path, frozenset({"Hawk.log".lower()}))
    assert found is not None and found[0] == "hawk" and "next to Hawk.log" in found[1]
    name = path.rsplit("/", 1)[1]
    found = recognize.recognize(f"evidence/Hawk_contoso_20261001_120000/User/{name}")
    assert found is not None and found[0] == "hawk" and "Hawk output folder" in found[1]


def test_the_distinctive_names_need_no_context():
    assert recognize.HAWK_DISTINCTIVE_FILES == ("hawk.log", "_investigate.txt")
    assert recognize.HAWK_DISTINCTIVE_PREFIXES == ("_Investigate_", "Hawk_Help")
    for p in ("Hawk.log", "_Investigate.txt", "_Investigate_Consent_Grants.csv", "Hawk_Help.txt"):
        assert recognize.recognize(f"evidence/{p}") is not None and recognize.generic_hawk_name(p) is None


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


@pytest.mark.parametrize("rel, source, data", [
    ("Hawk_contoso_20261001_120000/User/jo/Audit_Log_Full_jo.csv", "m365-ual",
     lambda: fx.csv_bytes(fx.SUAL_HEADER, fx.session(2))),
    ("hawkrun/Message_Trace.csv", "m365-ual", lambda: fx.csv_bytes(fx.SUAL_HEADER, fx.session(2))),
    ("azure_ad_signin/2026-10-01/AADSigninLog_contoso.onmicrosoft.com_2026-10-01_08-00-00.json", "entra-signins",
     lambda: efx.body_bytes(efx.body([efx.signin_v1(0)]))),
])
def test_a_recognized_file_is_hashed_recorded_and_not_parsed(tmp_path, capsys, rel, source, data):
    root = _case(tmp_path)
    p = root / "evidence" / rel
    p.parent.mkdir(parents=True)
    p.write_bytes(data())
    p.chmod(0o444)
    if rel.startswith("hawkrun/"):
        (p.parent / "Hawk.log").write_text("synthetic log\n")
    assert main(["intake", str(root), str(p), "--source", source]) == 1
    io = capsys.readouterr()
    assert "[recognized]" in io.out and "was recognized as" in io.err and "not parsed" in io.err
    case = json.loads((root / "case.json").read_text(encoding="utf-8"))
    (e,) = case["evidence"]
    assert e["role"] == "recognized" and e["collector"] in ("hawk", "dfir-o365rc") and e["collector_basis"] == "recognized"
    assert e["completeness"] == "not_evaluable" and e["store_schema"] == 3 and "records_parsed" not in e
    assert e["license"] in ("MIT", "GPL-3.0") and len(e["sha256"]) == 64
    assert case["min_reader"] == "0.3.0"
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        for t in ("m365_ual", "m365_signin", "m365_identity_obs", "m365_field_stats", "m365_reject"):
            assert con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] == 0
    finally:
        con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 0
    # the same file again is skipped, as any file already in the case
    assert main(["intake", str(root), str(p), "--source", source]) == 0
    assert "already in the case" in capsys.readouterr().err


def test_a_genuine_ual_csv_named_like_a_generic_hawk_prefix_is_parsed(tmp_path, capsys):
    """A Search-UnifiedAuditLog CSV (schema-derived, tests/m365_ual_fixtures.py) named MailItemsAccessed.csv, alone in
    its folder, is read by the UAL parser, and intake notes the name."""
    root = _case(tmp_path)
    p = root / "evidence" / "export" / "MailItemsAccessed.csv"
    p.parent.mkdir(parents=True)
    p.write_bytes(fx.csv_bytes(fx.SUAL_HEADER, fx.session(3)))
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "m365-ual"]) == 0
    io = capsys.readouterr()
    assert "[parsed]" in io.out and "not recognized as Hawk output" in io.err
    (e,) = json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]
    assert e["role"] != "recognized" and e["shape"] == "ual.sual_csv" and e["records_parsed"] == 3
    assert "not recognized as Hawk output" in e["recognition_note"]
    assert main(["m365", "inspect", str(p)]) == 0


def test_inspect_agrees_with_intake_next_to_hawk_log(tmp_path, capsys):
    d = tmp_path / "run"
    d.mkdir()
    (d / "MailItemsAccessed.csv").write_bytes(fx.csv_bytes(fx.SUAL_HEADER, fx.session(1)))
    (d / "Hawk.log").write_text("synthetic log\n")
    assert main(["m365", "inspect", str(d / "MailItemsAccessed.csv")]) == 1
    assert "recognized only: hawk output" in capsys.readouterr().out
