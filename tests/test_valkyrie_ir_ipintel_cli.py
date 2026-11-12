"""``intake --source ip-intel`` through the command line: refused by a reader earlier than 0.3.0 (the version lowered to
0.2.0.dev1 here), which could not open the case it would write, and taken in, shown, verified, annotated, repaired and
left out of the SendGrid report by this version.

Fixtures: synthetic, written by the tests: an IP intelligence CSV in the layout of design section 6.11 with
documentation networks (RFC 5737, RFC 3849) and documentation ASNs (RFC 5398), and an activity CSV with the column
names of SendGrid's support article on the Email Activity CSV export and invented values (.example domains,
RFC 5737 addresses).
"""

import csv
import hashlib
import json
from pathlib import Path

import pytest

from valkyrie_ir import case as case_mod
from valkyrie_ir.cli import main

INTEL = ("network,asn,as_org,country,label\n"
         "192.0.2.0/24,AS64496,Example Transit,NL,vpn exit\n"
         "2001:db8::/32,64497,Example Mobile,DE,\n")
WINDOW = ["--filter", "all", "--requested-start", "2026-10-06T00:00:00Z", "--requested-end", "2026-10-06T01:00:00Z"]


def _tree(root: Path) -> dict:
    return {str(p.relative_to(root)): "dir" if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*"))}


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    p = root / "evidence" / "intel.csv"
    p.write_text(INTEL, encoding="utf-8")
    p.chmod(0o444)
    return root


def _activity(root: Path) -> Path:
    p = root / "evidence" / "a.csv"
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["processed", "message_id", "event", "api_key_id", "email", "originating_ip", "subject", "from"])
        for i in range(4):
            w.writerow([1791244800 + i, f"m{i}.filter0001.1.0", "processed", "KeyAbc123", f"user{i}@harbor.example",
                        "192.0.2.10", "Your order", "shop@sender.example"])
    p.chmod(0o444)
    return p


def _data(root: Path) -> dict:
    return json.loads((root / "case.json").read_text(encoding="utf-8"))


def test_an_earlier_reader_refuses_ip_intel_before_anything_changes(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(case_mod, "__version__", "0.2.0.dev1")
    root = _case(tmp_path)
    before = _tree(root)
    capsys.readouterr()
    assert main(["intake", str(root), str(root / "evidence" / "intel.csv"), "--source", "ip-intel"]) == 3
    err = capsys.readouterr().err
    assert "--source ip-intel: a case that holds such evidence needs valkyrie-ir 0.3.0 or later" in err
    assert f"this is valkyrie-ir {case_mod.__version__}" in err and "Nothing was changed" in err
    assert _tree(root) == before          # no store, no audit entry, case.json as it was


@pytest.fixture
def v030():
    """This version reads ip-intel evidence: its intake refuses nothing for a later reader."""
    assert case_mod.later_reader_for("ip-intel") is None


def test_with_a_v030_reader_intake_records_the_file_and_min_reader(tmp_path, capsys, v030):
    root = _case(tmp_path)
    f = root / "evidence" / "intel.csv"
    capsys.readouterr()
    assert main(["intake", str(root), str(f), "--source", "ip-intel", "--note", "from the analyst"]) == 0
    out, err = capsys.readouterr()
    assert "2 network(s) (1 IPv4, 1 IPv6), 1 with a label; stated by analyst, not reproduced" in out
    assert "no lookup was made" in err and "sendgrid report" not in out
    data = _data(root)
    (e,) = data["evidence"]
    assert data["min_reader"] == "0.3.0" and e["store_schema"] == 3 and e["source_type"] == "ip-intel"
    assert e["basis"] == "stated by analyst, not reproduced" and e["shape"] == "ipintel.csv"
    assert case_mod.newer_case(data, "0.2.0.dev1")[1] == ["case.json states min_reader 0.3.0"]
    log = [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]
    assert log[-1]["command"] == "intake" and log[-1]["inputs"][0]["path"] == "evidence/intel.csv"
    # the same file again is skipped; an option it does not read is refused
    assert main(["intake", str(root), str(f), "--source", "ip-intel"]) == 0
    assert "already in the case with the same SHA-256" in capsys.readouterr().err
    g = root / "evidence" / "other.csv"
    g.write_text(INTEL.replace("AS64496", "AS64499"), encoding="utf-8")
    assert main(["intake", str(root), str(g), "--source", "ip-intel", *WINDOW]) == 3
    assert "do not apply to --source ip-intel" in capsys.readouterr().err


def test_a_file_that_does_not_fit_is_refused_by_line_without_its_text(tmp_path, capsys, v030):
    root = _case(tmp_path)
    bad = root / "evidence" / "bad.csv"
    bad.write_text("network,asn,as_org,country\n192.0.2.0/24,1,Hidden Org,NL\n192.0.2.9/24,2,x,NL\n",
                   encoding="utf-8")
    assert main(["intake", str(root), str(bad), "--source", "ip-intel"]) == 3
    err = capsys.readouterr().err
    assert "line 3: network is not a network in CIDR notation (it has host bits set)" in err
    assert "Hidden Org" not in err and _data(root)["evidence"] == []


def test_verify_show_annotate_and_repair_read_ip_intel_entries(tmp_path, capsys, v030):
    root = _case(tmp_path)
    assert main(["intake", str(root), str(root / "evidence" / "intel.csv"), "--source", "ip-intel"]) == 0
    capsys.readouterr()
    assert main(["verify", str(root)]) == 0
    assert "problem" not in capsys.readouterr().out.lower()
    rid = hashlib.sha256(f"{_data(root)['evidence'][0]['sha256']}:1".encode()).hexdigest()
    assert main(["show", str(root), rid[:16]]) == 0
    out = capsys.readouterr().out
    assert '"parsed_record": 1' in out and "Example Transit" in out
    assert main(["evidence", "annotate", str(root), "1", "--note", "checked with the analyst"]) == 0
    assert main(["evidence", "annotate", str(root), "1", "--requested-start", "2026-10-01T00:00:00Z"]) == 3
    assert "covers no time" in capsys.readouterr().err
    assert main(["case", "repair", str(root), "--dry-run"]) == 0
    # a changed row is found
    import duckdb
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"))
    try:
        con.execute("UPDATE ipintel_net SET country = 'US' WHERE ordinal = 1")
    finally:
        con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    out = capsys.readouterr()
    assert "1 ipintel_net row(s) fail the check of columns" in out.out + out.err


def test_a_case_with_sendgrid_and_ip_intel_evidence_reports_sendgrid_only(tmp_path, capsys, v030):
    root = _case(tmp_path)
    assert main(["intake", str(root), str(_activity(root)), "--source", "sendgrid-activity-csv", *WINDOW]) in (0, 1)
    assert main(["intake", str(root), str(root / "evidence" / "intel.csv"), "--source", "ip-intel"]) == 0
    assert main(["verify", str(root)]) == 0
    capsys.readouterr()
    assert main(["sendgrid", "report", str(root)]) in (0, 1)
    reports = sorted((root / "reports").glob("*.json"))
    assert reports
    doc = json.loads(reports[-1].read_text(encoding="utf-8"))
    assert "Example Transit" not in json.dumps(doc)   # the IP intelligence rows are not read as SendGrid evidence


def test_an_ip_intel_only_case_has_no_sendgrid_tables_and_verifies(tmp_path, capsys, v030):
    root = _case(tmp_path)
    assert main(["intake", str(root), str(root / "evidence" / "intel.csv"), "--source", "ip-intel"]) == 0
    import duckdb
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        tables = {r[0] for r in con.execute("SELECT table_name FROM information_schema.tables").fetchall()}
    finally:
        con.close()
    assert tables == {"ipintel_net"}
    assert main(["verify", str(root)]) == 0
    capsys.readouterr()
    assert main(["sendgrid", "report", str(root)]) == 1   # written, with "no activity export" to attend to
    assert "No activity export has been parsed" in capsys.readouterr().err
    md = next((root / "reports").glob("sendgrid-triage-*.md")).read_text(encoding="utf-8")
