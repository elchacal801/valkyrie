"""Playbook P0 (valkyrie_ir.m365.catalog) and ``m365 report`` (valkyrie_ir.m365.report, cli.cmd_m365_report): every P0
reference resolves in the vendored editions; the steps are the design's, P0-9 not declared and P0-5 with its note; the
report's sections, P0 states, files, audit entry and exit codes; no user principal name, address, display name or
mailbox name of a generator profile in the report; strings from the evidence escaped; a report that would hold an
address refused before anything is written.

Fixtures: SCHEMA-DERIVED (tests/m365_ual_fixtures.py says from which pages) and SYNTHETIC, SCHEMA-DERIVED generator
bundles (examples/m365/make_synthetic_tenant.py).
"""

import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from tests import m365_ual_fixtures as ufx
from valkyrie_ir import catalog as core_catalog
from valkyrie_ir import pseudonyms, references
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import catalog, report

ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "examples" / "m365" / "make_synthetic_tenant.py"
COLLECTED = "2026-10-06T09:00:00Z"


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _ual(root, *extra, start="2026-09-25T00:00:00Z"):
    p = root / "evidence" / "ual.csv"
    p.write_bytes(ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(3)))
    p.chmod(0o444)
    return main(["intake", str(root), str(p), "--source", "m365-ual", "--requested-start", start,
                 "--requested-end", COLLECTED, "--collected-utc", COLLECTED, *extra])


def _reports(root):
    return sorted((root / "reports").glob("m365-*"))


def _p0(doc) -> dict:
    return {s["id"]: s["state"] for s in doc["p0"]}


# ----- P0 in the catalog --------------------------------------------------------------------------------------------

def test_every_p0_reference_resolves_in_the_vendored_editions():
    result = references.run_check(core_catalog.Registry((), (catalog.P0,)))
    assert result.errors == [], "\n".join(references.format_result(result))
    assert result.registered == sum(len(s.references) for s in catalog.STEPS) == 26
    packs = {r.ref.split(":")[0] for s in catalog.STEPS for r in s.references}
    assert packs == {"ms-learn-ir", "ms-purview-exchange"}
    assert all(r.ref.endswith("@2026-11-10") for s in catalog.STEPS for r in s.references)
    assert references.render_json(catalog.references())["references"]   # every one renders


def test_the_steps_are_the_designs_p0_9_is_not_declared_and_p0_5_has_its_note():
    assert [s.id for s in catalog.STEPS] == ["P0-1", "P0-2", "P0-3", "P0-4", "P0-5", "P0-6", "P0-7", "P0-8",
                                             "P0-10", "P0-11"]
    assert catalog.ORDER == ("P0-1", "P0-2", "P0-3", "P0-4", "P0-5", "P0-6", "P0-7", "P0-8", "P0-9", "P0-10",
                             "P0-11")
    assert set(catalog.NOT_DECLARED) == {"P0-9"} and "no vendored edition" in catalog.NOT_DECLARED["P0-9"]
    assert set(catalog.NOTES) == {"P0-5"} and "Search-UnifiedAuditLog" in catalog.NOTES["P0-5"]
    assert all(s.references for s in catalog.STEPS)   # no step ships without a checked reference
    p07 = next(s for s in catalog.STEPS if s.id == "P0-7")
    assert [r.ref for r in p07.references] == [
        "ms-learn-ir:ms-ir-password-spray.is-the-authentication-federated-or-managed@2026-11-10"]
    assert "@" not in "".join(s.text for s in catalog.STEPS)


def test_the_m365_pack_registers_p0_and_references_check_over_the_real_registry_finds_no_error(capsys):
    """Q48 and Q55: the m365 pack names m365.catalog, which declares PLAYBOOKS = (P0,) and no detection; the
    references check over the registry the command builds walks P0's 26 references with 0 errors."""
    assert catalog.PLAYBOOKS == (catalog.P0,) and not hasattr(catalog, "DETECTIONS")
    assert core_catalog.SOURCE_PACKS == ("valkyrie_ir.m365.catalog",)
    assert core_catalog.registry().playbooks == (catalog.P0,)
    result = references.run_check(core_catalog.registry())
    assert (len(result.errors), result.registered) == (0, 26)
    assert main(["references", "check", "--exit-code"]) == 0
    out, err = capsys.readouterr()
    assert err == "" and out.splitlines()[-1] == ("26 registered reference(s): 0 error(s), 0 changed, 0 gone, 0 with a "
                                                  "changed URL or title only")
    assert main(["references", "check", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert (doc["status"], doc["registered_references"], doc["errors"]) == ("ok", 26, [])


# ----- the report ---------------------------------------------------------------------------------------------------

def test_without_an_incident_window_the_report_exits_3_and_writes_nothing(tmp_path, capsys):
    root = _case(tmp_path)
    before = (root / "logs" / "valkyrie-audit.jsonl").read_bytes()
    assert main(["m365", "report", str(root)]) == 3
    assert "no start" in capsys.readouterr().err
    assert (root / "logs" / "valkyrie-audit.jsonl").read_bytes() == before and _reports(root) == []


def test_the_report_is_written_recorded_and_verified(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    capsys.readouterr()
    assert main(["m365", "report", str(root)]) == 1
    io = capsys.readouterr()
    md, js = [p for p in _reports(root) if p.suffix == ".md"], [p for p in _reports(root) if p.suffix == ".json"]
    assert len(md) == len(js) == 1 and md[0].stem == js[0].stem
    assert f"Report: {md[0]}" in io.out and io.out.rstrip().splitlines()[-1].startswith("Audit head: entry")
    assert "WARNING: P0-2: answered with limits" in io.err and "NOTE: P0-9: not declared" in io.err
    text = md[0].read_text()
    for heading in ("## Case and tenant", "## Evidence by shape and status", "## Coverage", "## Deadlines",
                    "## Field availability", "## Caps and truncation", "## What the evidence cannot show",
                    "## P0 checklist", "## Method", "### Vendor documentation (context, not evidence)"):
        assert heading in text, heading
    assert text.index("## Coverage") < text.index("## P0 checklist") < text.index("### Vendor documentation")
    assert "runs no detections" in text and "--expect-head" in text
    doc = json.loads(js[0].read_text())
    assert doc["kind"] == "m365-report" and doc["schema_version"] == 1
    assert [s["id"] for s in doc["p0"]] == list(catalog.ORDER)
    assert doc["vendor_documentation"]["kind"] == "vendor-documentation"
    assert len(doc["vendor_documentation"]["references"]) == len(catalog.references())
    log = [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]
    assert log[-1]["command"] == "m365 report"
    assert sorted(o["path"] for o in log[-1]["outputs"]) == sorted(f"reports/{p.name}" for p in _reports(root))
    assert log[-1]["result"]["p0"]["P0-9"] == "not_declared"
    assert doc["audit_head_before_report"]["seq"] == log[-2]["seq"]
    assert main(["verify", str(root)]) == 0
    assert main(["m365", "report", str(root)]) == 1   # a second report never overwrites the first
    assert len(_reports(root)) == 4


def test_p0_2_reads_the_earliest_record_and_the_declaration(tmp_path):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    now = datetime(2026, 11, 16, tzinfo=timezone.utc)
    doc = report.build(Case.open(root), None, now)
    p02 = next(s for s in doc["p0"] if s["id"] == "P0-2")
    assert p02["state"] == report.LIMITS and "after the window's start" in p02["reason"]
    # declared (design section 3: declarations settle it), with the statement's basis in the reason
    assert main(["m365", "declare", str(root), "--auditing-on-since", "2026-09-01T00:00:00Z"]) in (0, 1)
    p02 = next(s for s in report.build(Case.open(root), None, now)["p0"] if s["id"] == "P0-2")
    assert p02["state"] == report.ANSWERED and "stated by analyst, not reproduced" in p02["reason"]
    # a declaration the evidence contradicts (a record earlier than it) answers with limits
    assert main(["m365", "declare", str(root), "--auditing-on-since", "2026-10-02T00:00:00Z"]) in (0, 1)
    p02 = next(s for s in report.build(Case.open(root), None, now)["p0"] if s["id"] == "P0-2")
    assert p02["state"] == report.LIMITS and "conflicts with the evidence" in p02["reason"]
    # a record at the window's start shows auditing on then (ufx.session: records from 2026-10-01T08:00:00)
    assert main(["m365", "declare", str(root), "--incident-start", "2026-10-01T08:00:00Z"]) in (0, 1)
    p02 = next(s for s in report.build(Case.open(root), None, now)["p0"] if s["id"] == "P0-2")
    assert p02["state"] == report.ANSWERED


def test_the_declarations_are_shown_but_the_note_is_not(tmp_path):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert main(["m365", "declare", str(root), "--cloud", "commercial", "--audit", "standard",
                 "--note", "told by Alice Example"]) in (0, 1)
    assert main(["m365", "report", str(root)]) == 1
    for p in _reports(root):
        text = p.read_text()
        assert "Alice" not in text and "told by" not in text
    md = next(p for p in _reports(root) if p.suffix == ".md").read_text()
    assert "- cloud: `commercial` (stated by analyst, not reproduced)" in md


def test_strings_from_the_evidence_never_reach_the_report_raw(tmp_path, capsys):
    root = _case(tmp_path)
    ad = ufx.audit_data(0, Operation="\x1b[31mred\x1b[0m", UserId="evil\x1b]0;x\x07@contoso.example")
    p = root / "evidence" / "e.csv"
    p.write_bytes(ufx.csv_bytes(ufx.SUAL_HEADER, [ufx.sual_row(ad, 1, 1)]))
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "m365-ual", "--collected-utc", COLLECTED,
                 "--requested-start", "2026-09-30T00:00:00Z", "--requested-end", COLLECTED]) in (0, 1)
    capsys.readouterr()
    assert main(["m365", "report", str(root)]) == 1
    io = capsys.readouterr()
    for text in [io.out, io.err] + [x.read_text() for x in _reports(root)]:
        assert "\x1b" not in text and "contoso" not in text and "evil" not in text


def test_a_cap_basis_from_the_evidence_is_escaped_in_both_files(tmp_path, capsys):
    """The cap basis of an auditLogQuery records file names the query object's status, a value from the evidence:
    it reaches the report escaped (no control character, backtick or pipe in a Markdown code span)."""
    root = _case(tmp_path)
    f = root / "evidence" / "records.json"
    f.write_text(json.dumps(ufx.records_body([ufx.audit_log_record(i) for i in range(3)])))
    q = root / "evidence" / "query.json"
    q.write_text(json.dumps(ufx.query_object(status="\x1b[31mrun|`ning")))
    for p in (f, q):
        p.chmod(0o444)
    assert main(["intake", str(root), str(f), "--source", "m365-ual", "--collected-utc", COLLECTED,
                 "--requested-start", "2026-10-01T00:00:00Z", "--requested-end", "2026-10-02T00:00:00Z",
                 "--query-object", str(q), "--request", ufx.records_request()]) == 1
    capsys.readouterr()
    assert main(["m365", "report", str(root)]) == 1
    md = next(p for p in _reports(root) if p.suffix == ".md").read_text()
    js = next(p for p in _reports(root) if p.suffix == ".json").read_text()
    line = next(x for x in md.splitlines() if x.startswith("- Evidence 1: `not_evaluable`"))
    assert "status is \\x1b[31mrun\\|'ning, not succeeded" in line
    doc = json.loads(js)
    assert any("status is \\x1b[31mrun|`ning, not succeeded" in b for b in doc["caps"][0]["cap_basis"])
    for text in (md, js):
        assert "\x1b" not in text


def test_a_report_that_would_hold_an_address_is_refused_before_anything_is_written(tmp_path, capsys, monkeypatch):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    real = report.build

    def leaky(case, con, now):
        doc = real(case, con, now)
        doc["labels"].append({"evidence_id": 1, "label": "user-01@contoso-synth.example"})
        return doc
    monkeypatch.setattr(report, "build", leaky)
    before = (root / "logs" / "valkyrie-audit.jsonl").read_bytes()
    capsys.readouterr()
    assert main(["m365", "report", str(root)]) == 3
    assert "holds an address" in capsys.readouterr().err
    assert _reports(root) == [] and (root / "logs" / "valkyrie-audit.jsonl").read_bytes() == before


def test_attention_is_false_only_when_covered_answered_and_without_conflicts():
    doc = {"coverage": {"status": "covered"}, "case": {"conflicts": []},
           "p0": [{"state": report.ANSWERED}, {"state": report.NOT_DECLARED}]}
    assert report.attention(doc) is False
    assert report.attention(dict(doc, coverage={"status": "covered_with_limits"}))
    assert report.attention(dict(doc, case={"conflicts": [{"declaration": "tenant_id"}]}))
    assert report.attention(dict(doc, p0=[{"state": report.LIMITS}]))
    assert report.attention(dict(doc, p0=[{"state": report.OPEN}]))


def test_a_case_that_needs_no_attention_exits_0(tmp_path, monkeypatch, capsys):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    monkeypatch.setattr(report, "attention", lambda doc: False)
    capsys.readouterr()
    assert main(["m365", "report", str(root)]) == 0


# ----- over the generator profiles ----------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def bundles(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("rep") / "bundles"
    proc = subprocess.run([sys.executable, "-I", str(GENERATOR), str(out), "--profile", "all"], capture_output=True,
                          text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr
    return out


# The P0 states each profile's world gives (examples/m365/make_synthetic_tenant.py, design section 10.1): smb-late,
# the anchor, has P0-2 with limits (auditing turned on partway through its history, no declaration) and its snapshots
# settle P0-3 and P0-7; p1-mid has no snapshot and no message trace; e5-mixed has no message trace.
P0_STATES = {
    "smb-late": {"P0-1": "answered_with_limits", "P0-2": "answered_with_limits", "P0-3": "answered",
                 "P0-4": "answered_with_limits", "P0-5": "answered", "P0-6": "answered_with_limits",
                 "P0-7": "answered", "P0-8": "answered_with_limits", "P0-9": "not_declared", "P0-10": "answered",
                 "P0-11": "answered_with_limits"},
    "p1-mid": {"P0-1": "answered_with_limits", "P0-2": "answered_with_limits", "P0-3": "open",
               "P0-4": "answered_with_limits", "P0-5": "answered_with_limits", "P0-6": "answered", "P0-7": "open",
               "P0-8": "open", "P0-9": "not_declared", "P0-10": "answered", "P0-11": "answered"},
    "e5-mixed": {"P0-1": "answered_with_limits", "P0-2": "answered_with_limits", "P0-3": "answered",
                 "P0-4": "answered_with_limits", "P0-5": "answered", "P0-6": "answered_with_limits",
                 "P0-7": "answered", "P0-8": "open", "P0-9": "not_declared", "P0-10": "answered",
                 "P0-11": "answered_with_limits"},
}


@pytest.mark.parametrize("profile", sorted(P0_STATES))
def test_each_profile_gives_its_p0_states_and_no_identity_in_the_report(bundles, tmp_path, capsys, profile):
    bundle = bundles / profile
    truth = json.loads((bundle / "GROUND_TRUTH.json").read_text())
    root = _case(tmp_path)
    ev = root / "evidence" / "b"
    shutil.copytree(bundle, ev)
    for f in truth["files"]:
        args = list(f["intake"])
        if "--query-object" in args:
            i = args.index("--query-object") + 1
            args[i] = str(ev / args[i])
        assert main(["intake", str(root), str(ev / f["path"]), *args]) in (0, 1), f["path"]
    if truth.get("declare"):
        assert main(["m365", "declare", str(root), *truth["declare"]]) == 0
    capsys.readouterr()
    assert main(["m365", "report", str(root)]) == 1
    io = capsys.readouterr()
    doc = json.loads(next(p for p in _reports(root) if p.suffix == ".json").read_text())
    assert _p0(doc) == P0_STATES[profile]
    assert doc["coverage"]["cells"] == sum(r["days"] for s in doc["coverage"]["scopes"] for r in s["runs"])
    people = [x for u in truth["world"]["users"] for x in (u["upn"], u["upn"].split("@")[0])]
    people += [f"Synthetic User {n:02d}" for n in range(1, 8)] + ["Synthetic Shared Mailbox", "Synthetic Contoso"]
    for text in [io.out, io.err] + [p.read_text() for p in _reports(root)]:
        assert not report.ADDRESS.search(text)
        text = pseudonyms.TOKEN.sub("<pseudonym>", text)   # Q56: a pseudonym is no local part
        assert not [x for x in people if x.lower() in text.lower()], [x for x in people if x.lower() in text.lower()]
    assert main(["verify", str(root)]) == 0
