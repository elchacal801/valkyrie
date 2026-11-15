"""``m365 declare``: the analyst's statements in case.json ``declarations`` (valkyrie_ir.declarations), their labels,
their comparison with the evidence, the audit log entry, and the incident window they give coverage
(coverage.case_window).

Fixtures: SYNTHETIC. Cases are created by ``case init``; tenant IDs are invented GUIDs; the manifests with evidence
entries are written in this file with the keys the v0.3.0 design gives Microsoft 365 entries (``tenant_ids``,
``requested_start``, ``collected_utc``), not by a parser. The conflict tests use a stand-in for the evidence facts
(declarations.FACT_SOURCES replaced by a test), so that each relation can be tested without a parser; the comparison
of a declared tenant with the tenant IDs a parsed UAL file records is tested in tests/test_valkyrie_ir_m365_tenant.py.
"""

import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from valkyrie_ir import case as case_mod
from valkyrie_ir import coverage as cv
from valkyrie_ir import declarations as dl
from valkyrie_ir import registry
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import privacy

TENANT = "8F2C1B9E-3D4A-4C5B-9E6F-0A1B2C3D4E5F"
OTHER = "11111111-2222-4333-8444-555555555555"


def _tree(root: Path) -> dict:
    """Every file and directory with its SHA-256; the empty lock file a command takes is not a change."""
    return {str(p.relative_to(root)): "dir" if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.name != ".valkyrie.lock"}


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _data(root: Path) -> dict:
    return json.loads((root / "case.json").read_text(encoding="utf-8"))


def _log(root: Path) -> list[dict]:
    return [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text(encoding="utf-8").splitlines()]


# ----- values ----------------------------------------------------------------------------------------------------

def test_each_value_is_checked_against_its_form():
    assert dl.check("tenant_id", TENANT) == TENANT.lower()
    assert dl.check("cloud", "gcc-high") == "gcc-high"
    assert dl.check("remediated_utc", "2026-10-07T16:00:00+02:00") == "2026-10-07T14:00:00Z"
    assert dl.check("incident_start", "2026-10-01") == "2026-10-01T00:00:00Z"   # a date reads as UTC midnight
    for key, value, words in [("tenant_id", "contoso.onmicrosoft.com", "is not a tenant ID"),
                              ("tenant_id", TENANT + "\n", "is not a tenant ID"),
                              ("entra_edition", "premium", "is not one of free, p1, p2, unknown"),
                              ("auditing_on_since", "last spring", "--auditing-on-since"),
                              ("tenant_id", "x" * 500, "...")]:
        with pytest.raises(dl.DeclarationError) as e:
            dl.check(key, value)
        assert words in str(e.value) and len(str(e.value)) < 200
    assert dl.check_note("renamed from jo@harbor.example's export") == "renamed from jo@harbor.example's export"
    for bad in ("", "a\nb", "a\u202eb", "a\x1b[2Jb", "n" * (dl.MAX_NOTE + 1)):
        with pytest.raises(dl.DeclarationError):
            dl.check_note(bad)


def test_the_latest_statement_of_a_key_is_in_force_and_every_one_stays():
    data: dict = {}
    dl.record(data, {"entra_edition": "free", "cloud": "commercial"}, None, "2026-11-12T10:00:00.000001Z")
    dl.record(data, {"entra_edition": "p1"}, "license checked", "2026-11-12T11:00:00.000001Z")
    cur = dl.current(data)
    assert cur["entra_edition"] == {"value": "p1", "declared_utc": "2026-11-12T11:00:00.000001Z", "basis": dl.BASIS,
                                    "declaration": 2, "replaced": 1}
    assert cur["cloud"]["declaration"] == 1 and len(dl.history(data)) == 2
    assert dl.damage(data["declarations"]) == []


@pytest.mark.parametrize("bad, words", [
    ({}, "is not a list"),
    ([1], "is not an object"),
    ([{"declared_utc": "now", "basis": dl.BASIS, "statements": {}}], "no declared_utc"),
    ([{"declared_utc": "2026-11-12T10:00:00Z", "basis": "guessed", "statements": {}}], "no basis"),
    ([{"declared_utc": "2026-11-12T10:00:00Z", "basis": dl.BASIS, "statements": {"color": "x"}}], "known keys"),
    ([{"declared_utc": "2026-11-12T10:00:00Z", "basis": dl.BASIS, "statements": {"remediated_utc": "soon"}}],
     "time statement"),
])
def test_declarations_not_as_written_are_damage(bad, words):
    assert any(words in p for p in dl.damage(bad))


def test_a_statement_is_compared_only_with_a_fact_of_its_key():
    cur = {"tenant_id": {"value": TENANT.lower()}, "auditing_on_since": {"value": "2026-01-01T00:00:00Z"},
           "cloud": {"value": "gcc"}}
    facts = [dl.Fact("tenant_id", "one_of", OTHER, "the tenant IDs of evidence 3", (3,)),
             dl.Fact("cloud", "equals", "gcc", "a snapshot"),
             dl.Fact("auditing_on_since", "off_at", "2026-03-01T00:00:00Z", "an audit configuration snapshot"),
             dl.Fact("entra_edition", "equals", "p2", "a license snapshot")]   # no statement of it: not read
    got = dl.conflicts(cur, facts)
    assert [(c.key, c.fact.source) for c in got] == [("tenant_id", "the tenant IDs of evidence 3"),
                                                     ("auditing_on_since", "an audit configuration snapshot")]
    assert "is contradicted by the tenant IDs of evidence 3: one of '11111111" in got[0].text()
    assert "Both are kept and both are shown" in got[0].text()
    later = {"auditing_on_since": {"value": "2026-04-01T00:00:00Z"}}       # on since after it was seen off
    assert dl.conflicts(later, facts[2:3]) == []


def test_tenant_ids_of_evidence_entries_are_facts():
    data = {"evidence": [{"evidence_id": 1, "tenant_ids": [OTHER, TENANT]}, {"evidence_id": 2},
                         {"evidence_id": 3, "tenant_ids": ["not-a-guid"]}]}
    (f,) = dl.tenant_facts(data)
    assert (f.key, f.relation, f.evidence_ids) == ("tenant_id", "one_of", (1,))
    assert set(f.value.split(",")) == {OTHER, TENANT.lower()}
    assert dl.conflicts({"tenant_id": {"value": TENANT.lower()}}, [f]) == []


# ----- the command ----------------------------------------------------------------------------------------------

def test_declare_records_each_statement_labeled_with_its_time(tmp_path, capsys):
    root = _case(tmp_path)
    capsys.readouterr()
    rc = main(["m365", "declare", str(root), "--tenant-id", TENANT, "--cloud", "commercial", "--entra-edition", "free",
               "--audit", "standard", "--auditing-on-since", "2026-09-01T00:00:00Z", "--incident-start",
               "2026-10-01T00:00:00Z", "--remediated-utc", "2026-10-07T14:00:00Z",
               "--note", "told by jo@harbor.example on the call"])
    out, err = capsys.readouterr()
    assert rc == 0
    data = _data(root)
    (d,) = data["declarations"]
    assert d["basis"] == "stated by analyst, not reproduced" and d["note"] == "told by jo@harbor.example on the call"
    assert d["statements"] == {"tenant_id": TENANT.lower(), "cloud": "commercial", "entra_edition": "free",
                               "audit": "standard", "auditing_on_since": "2026-09-01T00:00:00Z",
                               "incident_start": "2026-10-01T00:00:00Z", "remediated_utc": "2026-10-07T14:00:00Z"}
    assert data["min_reader"] == "0.3.0"                      # a declarations key needs a 0.3.0 reader (K3)
    assert f"Declaration 1, {d['declared_utc']}: stated by analyst, not reproduced." in out
    assert f"--tenant-id '{TENANT.lower()}': the tenant ID" in out and "Audit head: entry 2" in out
    assert "no evidence in this case states the tenant ID, so the statement was not compared with evidence" in err
    assert "no conflict" not in (out + err).lower()
    entry = _log(root)[-1]
    assert entry["command"] == "m365 declare" and entry["result"]["statements"] == d["statements"]
    assert entry["result"]["conflicts"] == [] and entry["result"]["note"] is True
    assert "--note" in entry["argv"] and "told by <email> on the call" in entry["argv"]
    assert "jo@harbor.example" not in (root / "logs" / "valkyrie-audit.jsonl").read_text(encoding="utf-8")
    assert main(["verify", str(root)]) == 0


def test_only_declare_masks_its_note_in_the_audit_log():
    argv = ["evidence", "annotate", "c", "1", "--note", "jo@harbor.example"]
    assert privacy.mask_argv(argv) == argv                    # as before: every other command keeps its note
    assert privacy.mask_argv(["m365", "declare", "c", "--no=jo@harbor.example"], ("--note",))[-1] == "--no=<email>"


def test_a_later_statement_replaces_one_in_force_and_both_stay(tmp_path, capsys):
    root = _case(tmp_path)
    assert main(["m365", "declare", str(root), "--entra-edition", "free"]) == 0
    capsys.readouterr()
    assert main(["m365", "declare", str(root), "--entra-edition", "p1"]) == 0
    out = capsys.readouterr().out
    assert "--entra-edition 'p1': the Entra ID edition (replaces 'free' of declaration 1, which stays recorded)" in out
    assert [d["statements"] for d in _data(root)["declarations"]] == [{"entra_edition": "free"},
                                                                      {"entra_edition": "p1"}]
    assert main(["m365", "declare", str(root), "--note", "the call with the tenant's admin"]) == 0
    assert _data(root)["declarations"][-1] == {**_data(root)["declarations"][-1], "statements": {}}


@pytest.mark.parametrize("argv, code, words", [
    ([], 2, "give at least one statement"),
    (["--tenant-id", "contoso.onmicrosoft.com"], 3, "is not a tenant ID"),
    (["--incident-start", "2026-10-08T00:00:00Z", "--remediated-utc", "2026-10-07T00:00:00Z"], 3,
     "must be before the remediation time"),
    (["--note", "line one\nline two"], 3, "line-separator"),
    (["--cloud", "azure"], 2, "invalid choice"),
])
def test_a_declaration_that_does_not_fit_changes_nothing(tmp_path, capsys, argv, code, words):
    root = _case(tmp_path)
    before = _tree(root)
    capsys.readouterr()
    try:
        rc = main(["m365", "declare", str(root), *argv])
    except SystemExit as e:                       # argparse refuses a choice it does not offer
        rc = e.code
    assert rc == code
    assert words in capsys.readouterr().err
    assert _tree(root) == before


def test_a_reversed_window_against_a_statement_in_force_is_refused(tmp_path, capsys):
    root = _case(tmp_path)
    assert main(["m365", "declare", str(root), "--remediated-utc", "2026-10-07T00:00:00Z"]) == 0
    before = _tree(root)
    capsys.readouterr()
    assert main(["m365", "declare", str(root), "--incident-start", "2026-10-09T00:00:00Z"]) == 3
    assert "must be before the remediation time (2026-10-07T00:00:00Z)" in capsys.readouterr().err
    assert _tree(root) == before


def test_a_statement_the_evidence_contradicts_is_kept_both_are_shown_and_exit_is_1(tmp_path, capsys, monkeypatch):
    fact = dl.Fact("tenant_id", "one_of", OTHER, "the tenant IDs of evidence 7 (stand-in)", (7,))
    monkeypatch.setattr(dl, "FACT_SOURCES", [lambda case: [fact]])
    root = _case(tmp_path)
    capsys.readouterr()
    assert main(["m365", "declare", str(root), "--tenant-id", TENANT, "--cloud", "gcc"]) == 1
    out, err = capsys.readouterr()
    assert f"--tenant-id '{TENANT.lower()}' (stated by analyst, not reproduced) is contradicted by the tenant IDs " \
           f"of evidence 7 (stand-in): one of '{OTHER}'. Both are kept and both are shown" in err
    assert "--cloud: no evidence in this case states the cloud" in err
    assert "--tenant-id: no evidence" not in err
    assert _data(root)["declarations"][0]["statements"]["tenant_id"] == TENANT.lower()   # kept
    assert _log(root)[-1]["result"]["conflicts"] == [
        {"key": "tenant_id", "stated": TENANT.lower(), "source": "the tenant IDs of evidence 7 (stand-in)",
         "evidence_ids": [7]}]


def test_a_case_whose_declarations_were_damaged_is_refused(tmp_path, capsys):
    root = _case(tmp_path)
    assert main(["m365", "declare", str(root), "--cloud", "gcc"]) == 0
    p = root / "case.json"
    d = _data(root)
    d["declarations"][0]["statements"]["cloud"] = 5
    p.write_text(json.dumps(d), encoding="utf-8")
    capsys.readouterr()
    assert main(["verify", str(root)]) == 3
    assert "declaration 1 has statements" in capsys.readouterr().err


EARLIER = os.environ.get("VALKYRIE_EARLIER_READER")


@pytest.mark.skipif(not EARLIER, reason="VALKYRIE_EARLIER_READER names no earlier valkyrie-ir")
def test_an_earlier_reader_refuses_a_case_with_declarations_and_changes_nothing(tmp_path):
    root = _case(tmp_path)
    assert main(["m365", "declare", str(root), "--cloud", "gcc"]) == 0
    (root / "logs" / ".valkyrie.lock").unlink(missing_ok=True)
    before = _tree(root)
    for argv in (["verify", str(root)], ["evidence", "annotate", str(root), "1", "--note", "x"]):
        proc = subprocess.run([EARLIER, *argv], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
        assert proc.returncode == 3 and "this case needs valkyrie-ir 0.3.0 or later" in proc.stderr
        assert _tree(root) == before


# ----- the incident window ---------------------------------------------------------------------------------------

def _manifest(**top):
    entries = [{"evidence_id": 1, "source_type": "m365-ual", "role": "parsed",
                "requested_start": "2026-09-20T00:00:00Z", "collected_utc": "2026-10-10T08:00:00Z"},
               {"evidence_id": 2, "source_type": "entra-signins", "role": "recognized",
                "requested_start": "2026-09-25T00:00:00Z", "collected_utc": "2026-10-12T09:30:00Z"},
               {"evidence_id": 3, "source_type": "m365-ual", "role": "member-skipped",
                "requested_start": "2026-01-01T00:00:00Z",
                "collected_utc": "2026-12-01T00:00:00Z"}]   # not evidence the window reads
    return {"case_id": "c", "evidence": entries, **top}


def _utc(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def test_the_window_ends_at_the_latest_collection_time_without_a_declared_remediation():
    w = cv.case_window(_manifest())
    assert (w.start, w.end) == (_utc("2026-09-20T00:00:00Z"), _utc("2026-10-12T09:30:00Z"))
    assert (w.start_basis, w.end_basis) == ("earliest_requested_start", "latest_collected_utc")
    assert w.as_dict()["end_basis"] == "latest_collected_utc"


def test_the_declared_times_give_the_window_with_their_basis():
    data = _manifest()
    dl.record(data, {"incident_start": "2026-10-01T00:00:00Z", "remediated_utc": "2026-10-09T00:00:00Z"}, None,
              "2026-11-12T10:00:00Z")
    dl.record(data, {"remediated_utc": "2026-10-08T12:00:00Z"}, None, "2026-11-12T11:00:00Z")   # the latest wins
    w = cv.case_window(data)
    assert (w.start, w.end) == (_utc("2026-10-01T00:00:00Z"), _utc("2026-10-08T12:00:00Z"))
    assert (w.start_basis, w.end_basis) == ("incident_start_declared", "remediated_utc_declared")
    assert w.end_basis in cv.WINDOW_END_BASES and w.start_basis in cv.WINDOW_START_BASES


def test_a_window_with_no_time_for_an_end_is_not_evaluable_never_now():
    with pytest.raises(cv.WindowNotEvaluable, match="no end: no remediation time is declared"):
        cv.case_window({"case_id": "c", "evidence": [{"evidence_id": 1, "source_type": "m365-ual", "role": "parsed",
                                                       "requested_start": "2026-09-20T00:00:00Z"}]})
    with pytest.raises(cv.WindowNotEvaluable, match="no start"):
        cv.case_window({"case_id": "c", "evidence": []})
    data = _manifest()
    dl.record(data, {"remediated_utc": "2026-09-01T00:00:00Z"}, None, "2026-11-12T10:00:00Z")
    with pytest.raises(cv.WindowNotEvaluable, match="empty or reversed"):
        cv.case_window(data)


# Entries of other packs, as intake writes them for SendGrid and ip-intel: they never move the window.
OTHER_PACKS = [{"evidence_id": 4, "source_type": "sendgrid-activity-csv", "role": "parsed",
                "requested_start": "2026-01-01T00:00:00Z", "collected_utc": "2026-12-01T00:00:00Z"},
               {"evidence_id": 5, "source_type": "ip-intel", "role": "parsed", "requested_start": None,
                "collected_utc": "2026-12-02T00:00:00Z"},
               {"evidence_id": 6, "source_type": "sendgrid-config", "role": "parsed",
                "collected_utc": "2026-12-03T00:00:00Z"}]


def test_the_window_reads_only_microsoft_365_evidence():
    assert set(registry.M365_SOURCE_TYPE_NAMES) == {"m365-ual", "entra-signins", "entra-audit",
                                                       "exo-message-trace", "m365-snapshot"}
    # every name is registered by the m365 pack (m365-snapshot from M4 run 2); the window reads them
    assert set(registry.M365_SOURCE_TYPE_NAMES) & set(registry.source_names()) == {"m365-ual", "entra-signins",
                                                                                   "entra-audit", "exo-message-trace",
                                                                                   "m365-snapshot"}
    assert registry.m365_source_names() == ("m365-ual", "entra-signins", "entra-audit", "exo-message-trace",
                                            "m365-snapshot")
    data = _manifest()
    data["evidence"] += OTHER_PACKS
    w = cv.case_window(data)
    assert (w.start, w.end) == (_utc("2026-09-20T00:00:00Z"), _utc("2026-10-12T09:30:00Z"))
    assert (w.start_basis, w.end_basis) == ("earliest_requested_start", "latest_collected_utc")
    # an entry without a source type is not read either
    data["evidence"].append({"evidence_id": 7, "role": "parsed", "requested_start": "2026-01-01T00:00:00Z",
                             "collected_utc": "2026-12-04T00:00:00Z"})
    assert cv.case_window(data) == w
    # declared values still win over the evidence
    dl.record(data, {"incident_start": "2026-10-01T00:00:00Z", "remediated_utc": "2026-10-09T00:00:00Z"}, None,
              "2026-11-12T10:00:00Z")
    w = cv.case_window(data)
    assert (w.start, w.end) == (_utc("2026-10-01T00:00:00Z"), _utc("2026-10-09T00:00:00Z"))
    assert (w.start_basis, w.end_basis) == ("incident_start_declared", "remediated_utc_declared")


def test_a_case_with_only_other_evidence_and_no_declarations_has_no_window():
    with pytest.raises(cv.WindowNotEvaluable, match="no start: .* no Microsoft 365 evidence entry"):
        cv.case_window({"case_id": "c", "evidence": [dict(e) for e in OTHER_PACKS]})
    data = {"case_id": "c", "evidence": [dict(e) for e in OTHER_PACKS]}
    dl.record(data, {"incident_start": "2026-10-01T00:00:00Z"}, None, "2026-11-12T10:00:00Z")
    with pytest.raises(cv.WindowNotEvaluable, match="no end: .* no Microsoft 365 evidence entry"):
        cv.case_window(data)


def test_an_ip_intel_intake_does_not_give_a_case_a_window(tmp_path):
    root = _case(tmp_path)
    f = root / "evidence" / "intel.csv"
    f.write_text("network,asn,as_org,country\n192.0.2.0/24,64496,Example Transit,NL\n", encoding="utf-8")
    f.chmod(0o444)
    assert main(["intake", str(root), str(f), "--source", "ip-intel", "--collected-utc",
                 "2026-12-01T00:00:00Z"]) == 0
    (e,) = _data(root)["evidence"]
    assert e["source_type"] == "ip-intel" and e["collected_utc"] == "2026-12-01T00:00:00Z"
    with pytest.raises(cv.WindowNotEvaluable, match="no start"):
        cv.compute(case_mod.Case.open(root), None, None, "2026-11-12T00:00:00Z")
    assert main(["m365", "declare", str(root), "--incident-start", "2026-10-01T00:00:00Z"]) == 0
    with pytest.raises(cv.WindowNotEvaluable, match="no end"):
        cv.compute(case_mod.Case.open(root), None, None, "2026-11-12T00:00:00Z")


def test_the_window_of_a_case_made_by_the_commands(tmp_path):
    root = _case(tmp_path)
    assert main(["m365", "declare", str(root), "--incident-start", "2026-10-01T00:00:00Z",
                 "--remediated-utc", "2026-10-07T14:00:00Z"]) == 0
    w = cv.case_window(case_mod.Case.open(root).data)
    assert w.as_dict() == {"start_utc": "2026-10-01T00:00:00Z", "end_utc": "2026-10-07T14:00:00Z",
                           "start_basis": "incident_start_declared", "end_basis": "remediated_utc_declared"}


def test_coverage_without_a_window_takes_the_cases_window(tmp_path):
    root = _case(tmp_path)
    assert main(["m365", "declare", str(root), "--incident-start", "2026-10-01T00:00:00Z",
                 "--remediated-utc", "2026-10-03T00:00:00Z"]) == 0
    cov = cv.compute(case_mod.Case.open(root), None, None, "2026-11-12T00:00:00Z")
    assert cov.window.as_dict()["end_basis"] == "remediated_utc_declared"
    assert cov.window.end == _utc("2026-10-03T00:00:00Z")
    with pytest.raises(cv.WindowNotEvaluable):
        cv.compute(case_mod.Case.open(_case(tmp_path / "empty")), None, None, "2026-11-12T00:00:00Z")


# The characters tests/test_invisible_characters.py treats as invisible, besides the categories the note check refuses.
_INVISIBLE_EXAMPLES = [0x061C, 0x2060, 0x00AD, 0x180E, 0xE0041, 0x200B, 0x202E, 0x2066, 0xFEFF, 0x2028, 0x2029,
                       0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x2061, 0x0085, 0x0000]


@pytest.mark.parametrize("cp", _INVISIBLE_EXAMPLES, ids=lambda cp: f"U+{cp:04X}")
def test_a_note_with_an_invisible_character_is_refused_and_the_message_escapes_it(cp):
    note = f"call with the admin{chr(cp)} on Monday"
    with pytest.raises(dl.DeclarationError) as e:
        dl.check_note(note)
    msg = str(e.value)
    assert f"U+{cp:04X}" in msg and chr(cp) not in msg and "at character 20" in msg


def test_the_note_check_covers_every_character_the_repository_check_treats_as_invisible():
    from tests.test_invisible_characters import INVISIBLE
    for cp in INVISIBLE:
        with pytest.raises(dl.DeclarationError):
            dl.check_note(f"a{chr(cp)}b")
    # ordinary letters, marks and spaces of other scripts are kept
    for ok in ("Zoë met José", "会议记录", "مكالمة", "a\u00a0b", "e\u0301"):
        assert dl.check_note(ok) == ok


def test_a_note_with_an_invisible_character_exits_3_through_the_command_line(tmp_path, capsys):
    root = _case(tmp_path)
    capsys.readouterr()
    assert main(["m365", "declare", str(root), "--note", "x\u2060y"]) == 3
    err = capsys.readouterr().err
    assert "U+2060" in err and "\u2060" not in err
