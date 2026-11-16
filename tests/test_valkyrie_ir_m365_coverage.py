"""The coverage rules of the Microsoft 365 pack (valkyrie_ir.m365.coverage_rules) and ``m365 coverage``
(valkyrie_ir.m365.coverage_output, cli.cmd_m365_coverage): every scope has a retention statement before any of its
moments reads ``not_collected``; the recording rules (declared auditing-on time, the earliest record, off at
collection); the Free edition's premium-path cause; filtered files never in the tenant's cells; capped, not evaluable
and recognized entries; entry limits that are not coverage qualifiers; cases without a UAL table or without a store;
the command's exit codes, result file, audit entry and privacy.

Fixtures: SCHEMA-DERIVED (tests/m365_ual_fixtures.py, m365_trace_fixtures.py, m365_snapshot_fixtures.py say from
which pages); the generator bundles are checked in tests/test_valkyrie_ir_m365_generator.py.
"""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import duckdb
import pytest

from tests import m365_snapshot_fixtures as sfx
from tests import m365_trace_fixtures as tfx
from tests import m365_ual_fixtures as ufx
from valkyrie_ir import coverage
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import coverage_output, coverage_rules

COLLECTED = "2026-10-06T09:00:00Z"
NOW = datetime(2026, 11, 15, tzinfo=timezone.utc)


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _put(root: Path, name: str, data: bytes) -> Path:
    p = root / "evidence" / name
    p.write_bytes(data)
    p.chmod(0o444)
    return p


def _ual(root, name="ual.csv", n=3, *extra, start="2026-09-25T00:00:00Z", end=COLLECTED, collected=COLLECTED):
    """ufx.session(n): records from 2026-10-01T08:00:00, one a minute."""
    p = _put(root, name, ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(n)))
    window = ["--requested-start", start, "--requested-end", end] if start else []
    coll = ["--collected-utc", collected] if collected else []
    return main(["intake", str(root), str(p), "--source", "m365-ual", *window, *coll, *extra])


def _assess(root):
    c = Case.open(root)
    con = duckdb.connect(str(c.db_path), read_only=True) if c.db_path.exists() else None
    try:
        return coverage_output.compute(c, con, NOW)
    finally:
        if con is not None:
            con.close()


def _cells(cov, family=None, record_class=None, path=None, kind=None):
    return [c for c in cov.cells if (family is None or c["family"] == family)
            and (record_class is None or c["record_class"] == record_class) and (path is None or c["path"] == path)
            and (kind is None or c["principal_set"]["kind"] == kind)]


def _codes(cells) -> dict:
    return {c["day"]: c["code"] for c in cells}


# ----- every scope has a retention statement --------------------------------------------------------------------------

def test_a_one_source_case_states_every_family_and_never_reads_an_unheld_day_as_retained_without_a_basis(tmp_path):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    cov, facts = _assess(root)
    fams = {(c["family"], c["path"]) for c in cov.cells}
    assert fams == {("ual", "search-unifiedauditlog"), ("signin", "graph"), ("dir_audit", "graph"),
                    ("trace", "any")}
    # sign-ins of an edition not established: gone under 30 days is expired, under 7 only not established
    si = _codes(_cells(cov, "signin", "interactive"))
    assert si["2026-09-25"] == "retention_not_established" and si["2026-09-29"] == "retention_not_established"
    assert si["2026-09-30"] == "not_collected" and si["2026-10-06"] == "not_collected"
    assert set(_codes(_cells(cov, "trace")).values()) == {"not_collected"}   # 90 days: retained
    assert facts["inputs"]["entra_edition"] == {"class": None, "basis": "not_established"}


def test_without_any_collection_time_no_unheld_day_reads_as_not_collected(tmp_path):
    root = _case(tmp_path)
    assert _ual(root, collected=None) in (0, 1)
    assert main(["m365", "declare", str(root), "--remediated-utc", "2026-10-06T09:00:00Z"]) == 0
    cov, _ = _assess(root)
    unheld = [c for c in cov.cells if c["family"] != "ual"]
    assert unheld and {c["code"] for c in unheld} == {"retention_not_established"}


def test_a_case_without_a_store_or_a_ual_table_is_assessed(tmp_path, capsys):
    root = _case(tmp_path)
    assert main(["m365", "declare", str(root), "--incident-start", "2026-10-01T00:00:00Z",
                 "--remediated-utc", "2026-10-03T00:00:00Z"]) == 0
    assert not Case.open(root).db_path.exists()
    capsys.readouterr()
    assert main(["m365", "coverage", str(root)]) == 1
    out = capsys.readouterr().out
    assert "ual any all (tenant)" in out and "recording_not_established" in out
    # a case whose store holds message trace rows only (no m365_ual table)
    root2 = _case(tmp_path / "t")
    p = _put(root2, "t.csv", tfx.csv_bytes(tfx.rows(3)))
    assert main(["intake", str(root2), str(p), "--source", "exo-message-trace", "--collected-utc", COLLECTED,
                 "--requested-start", "2026-09-30T00:00:00Z", "--requested-end", COLLECTED]) in (0, 1)
    cov, _ = _assess(root2)
    assert {c["code"] for c in _cells(cov, "ual")} == {"recording_not_established"}
    assert "security.rt28" in {c["record_class"] for c in _cells(cov, "ual")}


# ----- recording ------------------------------------------------------------------------------------------------------

def test_before_the_earliest_record_auditing_is_not_established(tmp_path):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    cov, facts = _assess(root)
    days = _codes(_cells(cov, "ual", "all"))
    assert {days[d] for d in ("2026-09-25", "2026-09-30", "2026-10-01")} == {"recording_not_established"}
    assert days["2026-10-02"] == "covered"
    assert facts["inputs"]["earliest_ual_record_utc"] == "2026-10-01T08:00:00Z"


def test_a_declared_auditing_on_time_gives_not_recording_before_it(tmp_path):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert main(["m365", "declare", str(root), "--auditing-on-since", "2026-09-28T00:00:00Z"]) == 0
    cov, facts = _assess(root)
    cells = _cells(cov, "ual", "all")
    first = cells[0]
    assert first["code"] == "not_recording" and first["cause"] == "not_enabled_before_incident"
    assert "stated_by_analyst" in first["qualifiers"] and "auditing_on_since" in cov.declarations_used
    assert _codes(cells)["2026-09-28"] == "covered" and not facts["conflicts"]


def test_a_declared_auditing_on_time_after_a_record_conflicts_and_is_not_used(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert main(["m365", "declare", str(root), "--auditing-on-since", "2026-10-03T00:00:00Z"]) == 0
    cov, facts = _assess(root)
    assert facts["conflicts"][0]["declaration"] == "auditing_on_since"
    assert "not_recording" not in {c["code"] for c in _cells(cov, "ual", "all")}
    capsys.readouterr()
    assert main(["m365", "coverage", str(root)]) == 1
    assert "declaration conflict, auditing_on_since" in capsys.readouterr().out


def test_auditing_off_at_collection_leaves_the_time_after_the_latest_record_not_established(tmp_path):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    p = _put(root, "aalc.json", b'{"UnifiedAuditLogIngestionEnabled": false}')
    assert main(["intake", str(root), str(p), "--source", "m365-snapshot", "--collected-utc", COLLECTED,
                 "--command", sfx.AALC, "--powershell-session", "exchange-online"]) in (0, 1)
    cov, facts = _assess(root)
    days = {c["day"]: c for c in _cells(cov, "ual", "all")}
    assert days["2026-10-01"]["code"] == "recording_not_established"   # before the first and after the last record
    assert days["2026-10-02"]["code"] == "recording_not_established"
    assert "stated_by_analyst" in days["2026-10-02"]["qualifiers"]
    assert facts["inputs"]["auditing_at_collection"]["state"] == "off_at_collection"


# ----- sign-ins on Free -----------------------------------------------------------------------------------------------

def test_on_free_the_graph_path_is_not_collected_for_its_premium_license_and_older_days_expired(tmp_path):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert main(["m365", "declare", str(root), "--entra-edition", "free"]) == 0
    cov, _ = _assess(root)
    cells = {c["day"]: c for c in _cells(cov, "signin", "interactive")}
    assert cells["2026-09-25"]["code"] == "expired" and cells["2026-09-29"]["code"] == "expired"
    assert cells["2026-10-01"]["code"] == "not_collected"
    assert cells["2026-10-01"]["cause"] == "path_needs_premium_license" and "A3" in cells["2026-10-01"]["basis"]
    assert "entra_edition" in cov.declarations_used


# ----- files ----------------------------------------------------------------------------------------------------------

def test_a_filtered_file_is_never_in_the_tenants_cells(tmp_path):
    root = _case(tmp_path)
    assert _ual(root, "f.csv", 3, "--filter", "UserIds: one user") in (0, 1)
    cov, _ = _assess(root)
    filt = _cells(cov, "ual", "all", kind="user_filter")
    assert filt and filt[0]["principal_set"]["members"] == ["filter.e1"]
    assert "covered" in {c["code"] for c in filt}
    tenant = _cells(cov, "ual", kind="tenant")
    assert {c["path"] for c in tenant} == {"any"} and "covered" not in {c["code"] for c in tenant}


def test_a_capped_file_holds_only_its_records_and_a_not_evaluable_cap_is_a_qualifier(tmp_path):
    root = _case(tmp_path)
    p = _put(root, "blob.json", ufx.mgmt_bytes([ufx.audit_data(i) for i in range(3)]))   # a content blob: always
    assert main(["intake", str(root), str(p), "--source", "m365-ual", "--requested-start", "2026-09-25T00:00:00Z",
                 "--requested-end", COLLECTED, "--collected-utc", COLLECTED]) == 1   # not evaluable
    cov, _ = _assess(root)
    covered = [c for c in _cells(cov, "ual", "all") if c["code"] == "covered"]
    assert covered and all("cap_not_evaluable" in c["qualifiers"] for c in covered)
    root2 = _case(tmp_path / "b")
    p = _put(root2, "c.csv", ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(3, count=9)))   # ResultCount above the rows
    assert main(["intake", str(root2), str(p), "--source", "m365-ual", "--requested-start", "2026-09-25T00:00:00Z",
                 "--requested-end", COLLECTED, "--collected-utc", COLLECTED]) == 1
    assert json.loads((root2 / "case.json").read_text())["evidence"][0]["cap_state"] == "capped"
    cov, facts = _assess(root2)
    days = _codes(_cells(cov, "ual", "all"))
    assert days["2026-10-01"] == "recording_not_established" and days["2026-10-02"] == "not_collected"
    assert facts["entries"][0]["span"]["basis"] == "observed"


def _trace_case(tmp_path):
    root = _case(tmp_path)
    rows = [tfx.row(i, origin_timestamp=f"2026-10-0{1 + i} 10:00:00") for i in range(3)]
    p = _put(root, "t.csv", tfx.csv_bytes(rows))
    assert main(["intake", str(root), str(p), "--source", "exo-message-trace", "--collected-utc", COLLECTED,
                 "--requested-start", "2026-10-01T00:00:00Z", "--requested-end", "2026-10-04T00:00:00Z"]) == 1
    return root


def test_the_message_trace_cells_carry_the_assumed_time_zone(tmp_path, capsys):
    """Q37: time_zone_assumed is a coverage qualifier, so the cells of a message trace file read without a stated
    zone carry it, and nothing is listed beside them."""
    root = _trace_case(tmp_path)
    cov, facts = _assess(root)
    held = [c for c in _cells(cov, "trace", "messages", path="eac") if c["code"] == "covered"]
    assert held and all("time_zone_assumed" in c["qualifiers"] for c in held)
    assert facts["entries"][0]["limits_outside_cells"] == []
    assert coverage_output.status(cov, facts) != "covered"
    capsys.readouterr()
    assert main(["m365", "coverage", str(root)]) == 1
    out = capsys.readouterr().out
    assert "time_zone_assumed" in out and "a limit of the entry that its cells do not carry" not in out


def test_a_limit_outside_the_coverage_qualifiers_is_listed_and_never_reads_as_covered(tmp_path, monkeypatch):
    """An entry qualifier that is not a coverage qualifier (none that this build's intake records; an entry of
    another build may hold one) is listed beside the cells and keeps the status from covered."""
    root = _trace_case(tmp_path)
    monkeypatch.setattr(coverage, "QUALIFIERS", tuple(q for q in coverage.QUALIFIERS if q != "time_zone_assumed"))
    cov, facts = _assess(root)
    assert facts["entries"][0]["limits_outside_cells"] == ["time_zone_assumed"]
    assert coverage_output.status(cov, facts) != "covered"
    assert "  evidence 1: time_zone_assumed (a limit of the entry that its cells do not carry as a qualifier)" in \
        coverage_output.lines(cov, facts, "source", NOW)


def _hawk(root, *extra) -> int:
    """A Hawk log, which intake recognizes and does not read (valkyrie_ir.m365.recognize)."""
    hawk = root / "evidence" / "Hawk_contoso_20261001_101010"
    hawk.mkdir(exist_ok=True)
    p = hawk / "Hawk.log"
    p.write_bytes(b"synthetic\n")
    p.chmod(0o444)
    return main(["intake", str(root), str(p), "--source", "m365-ual", "--collected-utc", COLLECTED, *extra])


def test_a_recognized_file_holds_no_cell_and_is_listed(tmp_path, capsys):
    root = _case(tmp_path)
    assert _hawk(root) == 1
    assert main(["m365", "declare", str(root), "--incident-start", "2026-10-01T00:00:00Z"]) == 0
    cov, facts = _assess(root)
    assert facts["recognized"] == [{"evidence_id": 1, "collector": "hawk", "requested_window": None,
                                    "collector_unknown": "no requested window (--requested-start and "
                                                         "--requested-end)"}]
    assert "covered" not in {c["code"] for c in cov.cells}
    assert not any("collector_unknown" in c["qualifiers"] for c in cov.cells)


def test_a_recognized_files_requested_window_marks_its_unheld_moments_collector_unknown(tmp_path, capsys):
    """Q42: the moments of a recognized file's requested window that no read file holds carry collector_unknown in
    every tenant scope of its family; held moments, moments outside its window and other families do not."""
    root = _case(tmp_path)
    assert _ual(root, start="2026-09-28T00:00:00Z", end="2026-10-03T00:00:00Z") in (0, 1)
    assert _hawk(root, "--requested-start", "2026-09-25T00:00:00Z", "--requested-end", "2026-09-30T00:00:00Z") == 1
    cov, facts = _assess(root)
    assert facts["recognized"] == [{"evidence_id": 2, "collector": "hawk", "collector_unknown": None,
                                    "requested_window": {"start_utc": "2026-09-25T00:00:00Z",
                                                         "end_utc": "2026-09-30T00:00:00Z"}}]
    marked = {c["day"] for c in _cells(cov, "ual", "all", kind="tenant") if "collector_unknown" in c["qualifiers"]}
    assert marked == {"2026-09-25", "2026-09-26", "2026-09-27"}   # 09-28 and 09-29 are held by the read file
    assert all(not any("collector_unknown" in c["qualifiers"] for c in _cells(cov, fam))
               for fam in ("signin", "dir_audit", "trace"))
    assert {c["day"] for c in _cells(cov, "ual", "mailbox.non_e5_users") if "collector_unknown" in c["qualifiers"]} \
        == marked
    capsys.readouterr()
    assert main(["m365", "coverage", str(root)]) == 1
    assert ("evidence 2: recognized as hawk output and not read; its records are in no cell, and the unheld moments "
            "of its requested window (2026-09-25T00:00:00Z to 2026-09-30T00:00:00Z) carry collector_unknown") in \
        capsys.readouterr().out


def test_a_filtered_recognized_file_adds_no_qualifier_to_the_tenants_cells(tmp_path):
    root = _case(tmp_path)
    assert _hawk(root, "--requested-start", "2026-09-25T00:00:00Z", "--requested-end", "2026-09-30T00:00:00Z",
                 "--filter", "one user") == 1
    cov, facts = _assess(root)
    assert facts["recognized"][0]["collector_unknown"].startswith("a recorded filter")
    assert not any("collector_unknown" in c["qualifiers"] for c in cov.cells)


# ----- the core reads the pack's rules ----------------------------------------------------------------------------------

def test_coverage_compute_combines_the_packs_rules(tmp_path):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    c = Case.open(root)
    con = duckdb.connect(str(c.db_path), read_only=True)
    try:
        cov = coverage.compute(c, con, None, NOW)
    finally:
        con.close()
    assert cov.cells == _assess(root)[0].cells


# ----- the command ----------------------------------------------------------------------------------------------------

def test_without_an_incident_window_the_command_exits_3_and_writes_nothing(tmp_path, capsys):
    root = _case(tmp_path)
    before = (root / "logs" / "valkyrie-audit.jsonl").read_bytes()
    assert main(["m365", "coverage", str(root)]) == 3
    assert "no start" in capsys.readouterr().err
    assert (root / "logs" / "valkyrie-audit.jsonl").read_bytes() == before
    assert not list((root / "analysis").rglob("coverage-*.json"))


def test_the_result_file_is_written_recorded_and_verified(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    capsys.readouterr()
    assert main(["m365", "coverage", str(root), "--json"]) == 1
    io = capsys.readouterr()
    doc = json.loads(io.out)
    assert doc["kind"] == "coverage" and doc["pack"] == "m365" and doc["pack_status"] == "not_covered"
    assert doc["banner"].startswith("valkyrie-ir") and "Result: analysis/valkyrie/results/coverage-" in io.err
    (res,) = (root / "analysis" / "valkyrie" / "results").glob("coverage-*.json")
    assert json.loads(res.read_text())["cells"] == doc["cells"]
    log = [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]
    assert log[-1]["command"] == "m365 coverage" and log[-1]["outputs"][0]["path"].endswith(res.name)
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("by", ["source", "user", "day"])
def test_each_grouping_prints_every_scope_and_the_deadlines(tmp_path, capsys, by):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    capsys.readouterr()
    assert main(["m365", "coverage", str(root), "--by", by]) == 1
    out = capsys.readouterr().out
    assert f"Coverage cells by {by}:" in out and "Deadlines (computed against the time the command ran" in out
    assert "ual search-unifiedauditlog mailbox.non_e5_users (tenant)" in out
    assert "What the evidence cannot show:" in out and "Audit head:" in out


def test_a_case_covered_without_qualifiers_exits_0(tmp_path, capsys, monkeypatch):
    root = _case(tmp_path)
    assert main(["m365", "declare", str(root), "--incident-start", "2026-10-01T00:00:00Z",
                 "--remediated-utc", "2026-10-02T00:00:00Z"]) == 0
    w = coverage.case_window(Case.open(root).data)
    s = coverage.Scope("ual", "search-unifiedauditlog", "all")
    rule = coverage.Rule("t", files=(coverage.FileSpan(s, w.start, w.end, 1),))
    facts = {"entries": [], "conflicts": [], "labels": [], "recognized": [],
             "inputs": coverage_rules.assess(Case.open(root), None, w)["facts"]["inputs"]}
    monkeypatch.setattr(coverage_output, "compute", lambda case, con, now: (coverage.assess([rule], w, now), facts))
    capsys.readouterr()
    assert main(["m365", "coverage", str(root)]) == 0
    assert "Status: covered (1 cells)" in capsys.readouterr().out


def test_strings_from_the_evidence_never_reach_the_output(tmp_path, capsys):
    root = _case(tmp_path)
    ad = ufx.audit_data(0, Operation="\x1b[31mred\x1b[0m", UserId="evil\x1b]0;x\x07@contoso.example")
    p = _put(root, "e.csv", ufx.csv_bytes(ufx.SUAL_HEADER, [ufx.sual_row(ad, 1, 1)]))
    assert main(["intake", str(root), str(p), "--source", "m365-ual", "--collected-utc", COLLECTED,
                 "--requested-start", "2026-09-30T00:00:00Z", "--requested-end", COLLECTED]) in (0, 1)
    capsys.readouterr()
    assert main(["m365", "coverage", str(root)]) == 1
    io = capsys.readouterr()
    (res,) = (root / "analysis" / "valkyrie" / "results").glob("coverage-*.json")
    for text in (io.out, io.err, res.read_text()):
        assert "\x1b" not in text and "contoso" not in text and "evil" not in text


def test_the_deadlines_name_each_family_and_license_class(tmp_path):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    cov, _ = _assess(root)
    got = {(d["family"], d["license_class"]) for d in cov.deadlines}
    assert got == {("ual", "audit_standard"), ("ual", "e5_class_user"), ("signin", "entra_free"),
                   ("signin", "entra_p1_p2"), ("dir_audit", "entra_free"), ("dir_audit", "entra_p1_p2"),
                   ("trace", "any"), ("trace", "client_ip")}
    assert all(p["state"] in ("ahead", "leaving", "passed") for d in cov.deadlines for p in d["parts"])


def test_retention_findings_bound_an_unknown_reading_by_its_shortest_and_longest(tmp_path):
    s = coverage.Scope("signin", "graph", "interactive")
    w = coverage.Window("2026-09-01T00:00:00Z", "2026-10-06T00:00:00Z", "incident_start_declared",
                        "remediated_utc_declared")
    seven, thirty = coverage_rules._retention("signin.entra-free"), coverage_rules._retention("signin.entra-p1")
    found = coverage_rules.retention_findings(s, [seven, thirty], coverage.utc("2026-10-06T00:00:00Z"), w)
    assert [(f.code, coverage.iso(f.start), coverage.iso(f.end)) for f in found] == [
        ("expired", "2026-09-01T00:00:00Z", "2026-09-06T00:00:00Z"),
        ("retention_not_established", "2026-09-06T00:00:00Z", "2026-09-29T00:00:00Z")]
    assert coverage_rules.retention_findings(s, [seven], None, w)[0].code == "retention_not_established"


def test_a_wider_window_than_the_cases_is_stated_whole(tmp_path):
    """coverage.compute with a window the pack's rules are given: no day outside the case's own window is left to
    read not_collected for want of a statement."""
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    wide = coverage.Window("2026-08-01T00:00:00Z", "2026-10-06T09:00:00Z", "incident_start_declared",
                           "latest_collected_utc")
    c = Case.open(root)
    con = duckdb.connect(str(c.db_path), read_only=True)
    try:
        cov = coverage.compute(c, con, wide, NOW)
    finally:
        con.close()
    days = _codes(_cells(cov, "ual", "all"))
    assert days["2026-08-01"] == "recording_not_established" and len(days) == 67
    si = _codes(_cells(cov, "signin", "interactive"))
    assert si["2026-08-01"] == "expired"


def test_a_snapshot_label_never_reaches_the_output(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    p = _put(root, "skus.json", sfx.body("subscribedSkus", [sfx.sku(sfx.SPB)]))
    assert main(["intake", str(root), str(p), "--source", "m365-snapshot", "--collected-utc", COLLECTED,
                 "--request", sfx.request("subscribedSkus"), "--snapshot", "pulled by jo@harborline.example"]) in (0, 1)
    capsys.readouterr()
    assert main(["m365", "coverage", str(root)]) == 1
    io = capsys.readouterr()
    (res,) = (root / "analysis" / "valkyrie" / "results").glob("coverage-*.json")
    for text in (io.out, io.err, res.read_text()):
        assert "harborline" not in text and "pulled by" not in text
    assert "graph.subscribed_skus is complete in the latest snapshot" in io.out
