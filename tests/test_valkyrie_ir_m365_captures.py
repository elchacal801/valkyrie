"""The public-capture excerpts of tests/fixtures/m365/captures/ (design section 10.2): CAPTURES of real logs,
excerpted and pseudonymized as each provenance.json says (Invictus IR o365_dataset at 405ce04, CC BY 4.0; Splunk
attack_data at 4389fa7, Apache-2.0). Each excerpt is read with the result stated here: the Invictus excerpt as
ual.sual_csv, the Splunk files refused with their reason (no parser reads their layouts), and their records read on
their own as the common schema or the signIn resource. The files are checked against the SHA-256 their provenance
records, so a changed excerpt fails before any count does."""

import hashlib
import json
from pathlib import Path

import duckdb
import pytest

from valkyrie_ir import identity
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import entra, ual

CAPTURES = Path(__file__).resolve().parent / "fixtures" / "m365" / "captures"
INVICTUS = CAPTURES / "invictus" / "auditrecords-excerpt.csv"
SPLUNK = CAPTURES / "splunk"


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _copy(root: Path, src: Path) -> Path:
    p = root / "evidence" / src.name
    p.write_bytes(src.read_bytes())
    p.chmod(0o444)
    return p


@pytest.mark.parametrize("folder", ["invictus", "splunk"])
def test_each_excerpt_is_the_file_its_provenance_records(folder):
    prov = json.loads((CAPTURES / folder / "provenance.json").read_text(encoding="utf-8"))
    assert prov["commit"] and prov["license"] and prov["taken"] == "2026-11-13" and prov["attribution"]
    for f in prov["files"]:
        data = (CAPTURES / folder / f["file"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == f["sha256"], f["file"]
        assert "pseudonymized" in f["changed"]
    names = {p.name for p in (CAPTURES / folder).iterdir()} - {"provenance.json"}
    assert names == {f["file"] for f in prov["files"]}


def test_the_excerpts_hold_only_pseudonymized_addresses():
    import re
    for p in [INVICTUS, *SPLUNK.iterdir()]:
        text = p.read_text(encoding="utf-8")
        for addr in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text):
            host = addr.rsplit("@", 1)[1].lower()
            assert host.endswith((".example", "live.com", ".outlook.com", "microsoft.com")), (p.name, addr)
        for ip in re.findall(r"(?<![0-9.A-Za-z/])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])", text):
            assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), (p.name, ip)


def test_the_invictus_excerpt_reads_as_search_unifiedauditlog_output(tmp_path, capsys):
    root = _case(tmp_path)
    f = _copy(root, INVICTUS)
    assert main(["intake", str(root), str(f), "--source", "m365-ual"]) == 1
    io = capsys.readouterr()
    assert "user-" not in io.out + io.err   # no identity value is printed
    (e,) = json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]
    assert e["shape"] == "ual.sual_csv" and e["collector_basis"] == "recognized"
    assert e["records_parsed"] == 26 and e["records_rejected"] == 0
    # one of the three empty AuditData cells of the full file: stored and counted, never dropped
    assert e["records_audit_data_not_read"] == 1 and e["field_states"]["audit_data"] == {"populated": 25,
                                                                                        "absent_or_empty": 1}
    assert e["cap_state"] == "capped" and all("sual.result-count" in b for b in e["cap_basis"])
    assert len(e["tenant_ids"]) == 1 and e["observed_first_utc"] == "2021-04-16T08:23:59Z"
    assert e["observed_last_utc"] == "2021-07-19T17:55:04Z"
    assert e["columns_mapped"] == ["AuditData", "ResultIndex", "ResultCount"]
    assert {"_raw", "_indextime", "RunspaceId"} <= set(e["columns"]) and len(e["columns"]) == 43
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        assert con.execute("SELECT count(*) FROM m365_ual").fetchone()[0] == 26
        assert con.execute("SELECT count(*) FROM m365_ual_unique").fetchone()[0] == 25
        assert con.execute("SELECT count(DISTINCT ual_id) FROM m365_ual").fetchone()[0] == 24
        assert con.execute("SELECT max(copies) FROM m365_ual_unique").fetchone()[0] == 2
        assert con.execute("SELECT DISTINCT ts_basis FROM m365_ual WHERE ts_utc IS NOT NULL").fetchall() == \
            [("utc_by_schema",)]
        # the Splunk columns are kept unmapped in raw
        assert con.execute("SELECT count(*) FROM m365_ual WHERE json_extract_string(raw, '$._indextime') IS NOT "
                           "NULL").fetchone()[0] == 26
        res = identity.resolve(con)
    finally:
        con.close()
    s = res.summary()
    # a UserId given in two letter cases (B19) survives the pseudonymization: a heuristic link, not a merge; the
    # UserId of the two record type 40 records ("always SecurityComplianceAlerts") is no observation
    assert s["evaluable"] and s["observations"] == 52 and s["heuristic_links"].get("case_folded_upn") == 1, s
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("name", ["o365_suspicious_mailbox_rule.log", "o365_new_federated_domain.json"])
def test_the_splunk_management_activity_files_are_refused_and_their_records_read_as_the_common_schema(
        tmp_path, capsys, name):
    root = _case(tmp_path)
    f = _copy(root, SPLUNK / name)
    before = (root / "case.json").read_bytes()
    assert main(["intake", str(root), str(f), "--source", "m365-ual"]) == 3
    err = capsys.readouterr().err
    assert ("audit records one per line" in err or "no value array" in err) and "Nothing was changed" in err
    assert (root / "case.json").read_bytes() == before
    records = [json.loads(x) for x in (SPLUNK / name).read_text(encoding="utf-8").splitlines() if x.strip()]
    for k, rec in enumerate(records):
        d = ual.derive(rec, "ual.mgmt_api_json", f"r{k}")
        for fname in ("id", "creation_time", "record_type", "operation", "organization_id", "workload"):
            assert d.states[fname] == "populated", (name, fname)
        assert d.columns["ts_basis"] == "utc_by_schema"
    if name.startswith("o365_suspicious"):
        (rec,) = records
        d = ual.derive(rec, "ual.mgmt_api_json", "r")
        assert d.columns["client_ip"] == "203.0.113.231" and d.columns["session_id"] is not None
    else:
        assert len(records) == 2 and records[0]["Id"] == records[1]["Id"]   # one record, given twice


def test_the_splunk_azure_monitor_sign_ins_are_refused_and_each_reads_as_a_sign_in(tmp_path, capsys):
    root = _case(tmp_path)
    f = _copy(root, SPLUNK / "azure-audit.log")
    assert main(["intake", str(root), str(f), "--source", "entra-signins"]) == 3
    err = capsys.readouterr().err
    assert "no value array" in err and "Nothing was changed" in err
    rows = [json.loads(x) for x in (SPLUNK / "azure-audit.log").read_text(encoding="utf-8").splitlines() if x.strip()]
    assert len(rows) == 2 and {r["category"] for r in rows} == {"SignInLogs"}
    shape = entra.SHAPES_BY_NAME["signin.graph_beta"]
    for k, r in enumerate(rows):
        d = entra.derive(r["properties"], shape, f"r{k}", "unknown")
        assert d.states["id"] == "populated" and d.states["created_date_time"] == "populated"
        assert d.columns["ts_basis"] == "offset_in_value"
        assert {"tenantId", "rngcStatus"} <= set(d.keys_not_in_schema)
