"""A case written by the released valkyrie-ir 0.2.0.dev1 (master at commit 99c7a23) still opens, verifies and reports.

Fixture: tests/fixtures/sendgrid/released/case-0.2.0.dev1-master-99c7a23.tar.gz is a capture of what that version
wrote (the whole case folder), from two synthetic evidence files; tests/fixtures/sendgrid/README.md says how it was
made. The evidence values are invented: RFC 5737 addresses, .example domains. Fixture
tests/fixtures/sendgrid/early/case-0.2.0.dev1-e04b50d.json is the case.json that the first valkyrie-ir build wrote
for the same two files (a capture; the same README says how it was made and what was changed in it).
"""

import hashlib
import json
import os
import re
import stat
import tarfile
from pathlib import Path

import duckdb
import pytest

from valkyrie_ir.cli import main

FIXTURES = Path(__file__).parent / "fixtures" / "sendgrid" / "released"
ARCHIVE = FIXTURES / "case-0.2.0.dev1-master-99c7a23.tar.gz"
RECIPIENTS = ("ada@harbor.example", "bo@harbor.example", "cy@quay.example")
OK = (0, 1)


@pytest.fixture()
def released(tmp_path) -> Path:
    with tarfile.open(ARCHIVE) as tar:
        for m in tar.getmembers():      # the archive holds plain files and folders under case/ only
            assert (m.isfile() or m.isdir()) and m.name.split("/")[0] == "case" and ".." not in m.name.split("/")
        tar.extractall(tmp_path, filter="data")
    return tmp_path / "case"


def _entries(root: Path) -> list[dict]:
    return json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]


def _latest(root: Path, pattern: str) -> Path:
    return sorted((root / "reports").glob(pattern))[-1]


def test_the_fixture_is_what_the_released_version_wrote(released):
    data = json.loads((released / "case.json").read_text(encoding="utf-8"))
    assert data["created_by_tool"] == "0.2.0.dev1"
    assert [(e["source_type"], e["role"]) for e in data["evidence"]] == [("sendgrid-activity-csv", "parsed"),
                                                                        ("sendgrid-stats-json", "parsed")]
    # none of the keys the later code adds to an entry, and the evidence is the pair kept next to the archive
    assert not any("store_schema" in e or "min_reader" in e for e in data["evidence"]) and "min_reader" not in data
    for name in ("activity.csv", "stats.json"):
        assert (released / "evidence" / name).read_bytes() == (FIXTURES / name).read_bytes()
        entry = next(e for e in data["evidence"] if e["path"] == f"evidence/{name}")
        assert entry["sha256"] == hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest()
    # the released version's own outputs are in it: its reports, the table it names in British spelling, and the
    # restricted folder
    assert len(list((released / "reports").glob("sendgrid-*.md"))) == 2
    assert list((released / "analysis" / "valkyrie" / "results").glob("sendgrid-2*/organisations.csv"))
    assert list((released / "analysis" / "valkyrie" / "restricted").glob("recipients-*/recipients.csv"))


def test_a_case_written_by_the_released_version_verifies_as_it_is(released, capsys):
    before = {p: p.read_bytes() for p in released.rglob("*") if p.is_file() and p.name != ".valkyrie.lock"}
    assert main(["verify", str(released)]) == 0
    out = capsys.readouterr().out
    assert "Verification passed" in out and "PROBLEM" not in out
    # verify changes nothing but the audit log it appends to
    log = released / "logs" / "valkyrie-audit.jsonl"
    for p, data in before.items():
        if p != log:
            assert p.read_bytes() == data, p
    assert log.read_bytes().startswith(before[log])


def test_a_case_written_by_the_released_version_reports_and_exports(released, capsys):
    n_before = len(list((released / "reports").glob("*")))
    assert main(["sendgrid", "report", str(released), "--shareable"]) in OK
    assert len(list((released / "reports").glob("*"))) == n_before + 4
    js = json.loads(_latest(released, "sendgrid-triage-*.json").read_text(encoding="utf-8"))
    assert js["summary"]["totals"]["records"] == 7 and js["summary"]["totals"]["messages"] == 3
    assert [e["event"] for e in js["summary"]["events"]] == ["delivered", "processed", "click"]
    row = js["reconciliation"]["rows"][0]
    assert (row["stats_processed"], row["activity_processed_messages"], row["activity_minutes_covered"]) == (3, 3, 60)
    assert js["cross_file"]["sends_missing_from_exports"]["state"] == "not evaluable"
    md = _latest(released, "sendgrid-triage-*.md").read_text(encoding="utf-8")
    assert [int(x.split(".")[0][3:]) for x in md.splitlines() if x.startswith("## ")] == list(range(1, 14))
    # the table the released version wrote as organisations.csv is written under its present name
    res = sorted((released / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]
    assert (res / "organizations.csv").is_file() and not (res / "organisations.csv").exists()
    # no recipient address in the reports of either kind
    for p in list((released / "reports").glob("*")) + [q for q in res.parent.rglob("*.csv")]:
        text = p.read_text(encoding="utf-8", errors="replace")
        for r in RECIPIENTS:
            assert r not in text, (p, r)
    # a record of the released store is shown, and the restricted export is written next to the earlier one
    con = duckdb.connect(str(released / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    rid = con.execute("SELECT record_id FROM sg_event ORDER BY ordinal LIMIT 1").fetchone()[0]
    con.close()
    capsys.readouterr()
    assert main(["show", str(released), rid]) == 0
    assert "ada@harbor.example" in capsys.readouterr().out
    assert main(["sendgrid", "recipients", str(released), "--include-personal-data"]) == 0
    folders = sorted((released / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))
    assert len(folders) == 2 and stat.S_IMODE(os.stat(folders[-1]).st_mode) == 0o700
    assert main(["verify", str(released)]) == 0
    assert "Verification passed" in capsys.readouterr().out


def test_evidence_added_to_the_released_case_joins_its_records(released, tmp_path):
    """An intake by the present version into the released case: an Event Webhook file whose first event is a copy of
    a record the released version stored, and one message the export lacks."""
    from tests import sg_emaillogs_fixtures as F
    t0 = 1791244800
    events = [{"event": "processed", "email": "ada@harbor.example", "sg_message_id": "msg000.filter0001.1.0",
               "sg_event_id": F.sg_event_id("released-1"), "timestamp": t0},
              F.event("processed", t0 + 1200, "dee@quay.example", F.sg_message_id(7, 0))]
    p = released / "evidence" / "hook.jsonl"
    p.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    p.chmod(0o444)
    assert main(["intake", str(released), str(p), "--source", "sendgrid-webhook"]) in OK
    assert [e["source_type"] for e in _entries(released)][-1] == "sendgrid-webhook"
    assert main(["verify", str(released)]) == 0
    assert main(["sendgrid", "report", str(released)]) in OK
    js = json.loads(_latest(released, "sendgrid-triage-*.json").read_text(encoding="utf-8"))
    assert js["summary"]["totals"]["records"] == 8 and js["summary"]["totals"]["messages"] == 4
    assert sum(d["records"] for d in js["cross_file"]["exact_duplicates_removed"]) == 1
    miss = js["cross_file"]["sends_missing_from_exports"]
    assert (miss["state"], miss["records"], miss["messages"]) == ("evaluated", 1, 1)


# ----- K1 and K9 of the v0.3.0 design ------------------------------------------------------------------------------
EARLY = Path(__file__).parent / "fixtures" / "sendgrid" / "early" / "case-0.2.0.dev1-e04b50d.json"


def test_k1_the_released_case_needs_no_later_reader_and_this_version_adds_nothing_for_one(released, capsys):
    """No min_reader and no store_schema: every entry is read as store schema 2, the schema of its source type, and
    the commands of this version leave the manifest as the released version wrote it."""
    from valkyrie_ir import case as case_mod, registry
    raw = (released / "case.json").read_bytes()
    data = json.loads(raw)
    assert case_mod.newer_case(data) == (None, []) and case_mod.min_reader_needed(data) is None
    assert [registry.store_schema(e["source_type"]) for e in data["evidence"]] == [2, 2]
    for argv in (["verify"], ["sendgrid", "report"], ["sendgrid", "report", "--shareable"],
                 ["sendgrid", "recipients", "--include-personal-data"], ["verify"]):
        assert main([argv[0], *argv[1:2], str(released), *argv[2:]]) in OK, argv
    assert (released / "case.json").read_bytes() == raw


def test_k1_an_intake_into_the_released_case_adds_no_min_reader_and_no_store_schema(released):
    p = released / "evidence" / "more.csv"
    p.write_text("processed,message_id,event,email\n1791245000,msg100.filter0001.1.0,processed,ed@quay.example\n",
                 encoding="utf-8")
    p.chmod(0o444)
    assert main(["intake", str(released), str(p), "--source", "sendgrid-activity-csv", "--filter", "all",
                 "--requested-start", "2026-10-06T00:00:00Z", "--requested-end", "2026-10-06T01:00:00Z"]) in OK
    data = json.loads((released / "case.json").read_text(encoding="utf-8"))
    assert len(data["evidence"]) == 3 and "min_reader" not in data
    assert not any("store_schema" in e for e in data["evidence"])
    assert main(["verify", str(released)]) == 0


def test_k9_a_case_of_the_first_valkyrie_ir_build_opens_as_it_did(tmp_path):
    """The manifest of a case that the first valkyrie-ir build wrote (commit e04b50d, after the v0.1.0 tag; the tag
    itself holds no valkyrie-ir, and cannot be changed to refuse later cases). The reader check passes it, and
    opening and saving it change nothing."""
    from valkyrie_ir import case as case_mod
    raw = EARLY.read_bytes()
    data = json.loads(raw)
    assert data["created_by_tool"] == "0.2.0.dev1" and "min_reader" not in data
    assert not any("store_schema" in e for e in data["evidence"])
    assert case_mod.manifest_damage(data) == [] and case_mod.newer_case(data) == (None, [])
    assert case_mod.min_reader_needed(data) is None
    root = tmp_path / "case"
    root.mkdir()
    (root / "case.json").write_bytes(raw)
    case = case_mod.Case.open(root)
    assert (root / "case.json").read_bytes() == raw
    case.save()
    assert (root / "case.json").read_bytes() == raw


# ----- K6 of the v0.3.0 design --------------------------------------------------------------------------------------
# Fixture: tests/fixtures/sendgrid/released/outputs-0.2.0.dev1-master-047ffab.tar.gz holds the files that
# 'sendgrid report --shareable' and then 'sendgrid recipients --include-personal-data' wrote on the released case
# archive in a checkout of master at commit 047ffab (version 0.2.0.dev1, the code before the v0.3.0 work): a capture of
# that version's output; tests/fixtures/sendgrid/README.md says how it was made. The archive's own outputs were written
# by commit 99c7a23, before the change to American spelling, so they are not the reference.
OUTPUTS = FIXTURES / "outputs-0.2.0.dev1-master-047ffab.tar.gz"
_STAMP = re.compile(r"\d{8}T\d{6}Z")


def _normalized(root: Path, files: list[str], version: str) -> dict[str, str]:
    """The files, with the generation stamps (of the reports, and of the restricted folder), the audit head before
    the report and the version string replaced by placeholders, keyed by their normalized path."""
    def stamp(prefix):
        found = {s for f in files if f.startswith(prefix) for s in _STAMP.findall(f)}
        assert len(found) == 1, found
        return found.pop()
    report, restricted = stamp("reports/"), stamp("analysis/valkyrie/restricted/")
    triage = next(f for f in files if f.startswith("reports/sendgrid-triage-") and f.endswith(".json"))
    head = json.loads((root / triage).read_text(encoding="utf-8"))["audit_head_before_report"]["hash"]
    out = {}
    for f in files:
        s, mark = (restricted, "<RESTRICTED-STAMP>") if f.startswith("analysis/valkyrie/restricted/") \
            else (report, "<STAMP>")
        text = (root / f).read_bytes().decode("utf-8").replace(s, mark).replace(head, "<AUDIT-HEAD>")
        text = text.replace(f"valkyrie-ir {version}", "valkyrie-ir <VERSION>") \
            .replace(f'"tool_version": "{version}"', '"tool_version": "<VERSION>"')
        out[f.replace(s, mark)] = text
    return out


def test_k6_reports_tables_and_restricted_files_are_those_the_earlier_version_wrote(released, tmp_path):
    from valkyrie_ir import __version__
    with tarfile.open(OUTPUTS) as tar:
        for m in tar.getmembers():
            assert (m.isfile() or m.isdir()) and m.name.split("/")[0] == "outputs" and ".." not in m.name.split("/")
        tar.extractall(tmp_path / "earlier", filter="data")
    earlier = tmp_path / "earlier" / "outputs"
    before = {p for p in released.rglob("*")}
    assert main(["sendgrid", "report", str(released), "--shareable"]) in OK
    assert main(["sendgrid", "recipients", str(released), "--include-personal-data"]) == 0
    written = sorted(str(p.relative_to(released)) for p in released.rglob("*") if p.is_file() and p not in before)
    expected = sorted(str(p.relative_to(earlier)) for p in earlier.rglob("*") if p.is_file())
    assert len(written) == len(expected) == 64
    a = _normalized(earlier, expected, "0.2.0.dev1")
    b = _normalized(released, written, __version__)
    assert sorted(a) == sorted(b)
    for name in a:
        assert b[name] == a[name], name


# ----- K6 over all six SendGrid source types ------------------------------------------------------------------------
# Fixture: tests/fixtures/sendgrid/released/outputs-six-types-0.2.0.dev1-master-047ffab.tar.gz holds the files that
# 'sendgrid report --shareable' and then 'sendgrid recipients --include-personal-data' wrote, in a checkout of master
# at commit 047ffab, on the case of tests/test_valkyrie_ir_v020_combined.py (all six source types, intake orders A and
# B, its schema-derived evidence): a capture of that version's output; tests/fixtures/sendgrid/README.md says how it
# was made. The case is built as there (_write_evidence and _intake), with two inputs fixed so that the build is the
# same in every run: the campaign key secret, and the time every intake records (the intake time, and the end of the
# plausible range of timestamps, which is two days after it). Its _build is not used: it runs two report commands,
# whose file names are the same when both run within one second, and the case gets a random secret.
OUTPUTS_SIX = FIXTURES / "outputs-six-types-0.2.0.dev1-master-047ffab.tar.gz"
SIX_SECRET = "5" * 64 + "\n"
SIX_INTAKE_UTC = "2026-11-11T12:00:00.000000Z"


def _six_types_case(base: Path, order: str, monkeypatch) -> Path:
    from datetime import datetime, timezone

    from tests import test_valkyrie_ir_v020_combined as combined
    from valkyrie_ir import intake
    from valkyrie_ir.sendgrid import ingest
    root = base / "case"
    assert main(["case", "init", str(root)]) == 0
    secret = root / "analysis" / "valkyrie" / "shareable-key.secret"
    secret.write_text(SIX_SECRET, encoding="ascii")
    secret.chmod(0o600)
    cfg = combined._write_evidence(root / "evidence")
    real_range = ingest.plausible_range
    with monkeypatch.context() as m:
        m.setattr(intake, "utc_now", lambda: SIX_INTAKE_UTC)
        m.setattr(ingest, "plausible_range",
                  lambda now=None: real_range(now or datetime(2026, 11, 11, 12, tzinfo=timezone.utc)))
        for kind in combined.ORDERS[order]:
            assert combined._intake(root, kind, cfg) in OK, kind
    return root


@pytest.fixture(scope="module")
def six_types_earlier(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("six-types-earlier")
    with tarfile.open(OUTPUTS_SIX) as tar:
        for m in tar.getmembers():
            assert (m.isfile() or m.isdir()) and m.name.split("/")[0] == "outputs" and ".." not in m.name.split("/")
        tar.extractall(out, filter="data")
    return out / "outputs"


@pytest.mark.parametrize("order", ["A", "B"])
def test_k6_all_six_source_types_give_the_reports_tables_and_restricted_files_the_earlier_version_wrote(
        six_types_earlier, tmp_path, monkeypatch, order):
    from valkyrie_ir import __version__
    earlier = six_types_earlier / order
    root = _six_types_case(tmp_path, order, monkeypatch)
    before = {p for p in root.rglob("*")}
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    written = sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and p not in before)
    expected = sorted(str(p.relative_to(earlier)) for p in earlier.rglob("*") if p.is_file())
    assert len(written) == len(expected) == 87
    a = _normalized(earlier, expected, "0.2.0.dev1")
    b = _normalized(root, written, __version__)
    assert sorted(a) == sorted(b)
    for name in a:
        assert b[name] == a[name], name
