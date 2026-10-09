"""Tests for the valkyrie-ir SendGrid triage CLI.

Inputs are either the schema-derived fixture in tests/fixtures/sendgrid/ (see its README) or small SYNTHETIC CSVs
built inline below. Neither is a capture of real SendGrid output.
"""

import csv
import gzip
import json
import os
import stat
import zipfile
from pathlib import Path

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir import audit  # noqa: E402
from valkyrie_ir.case import Case, CaseError  # noqa: E402
from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import analyze as sg_analyze  # noqa: E402
from valkyrie_ir.sendgrid.schema import map_columns  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "sendgrid" / "activity_schema_derived.csv"
HEADER = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "credential_id", "subject", "from",
          "email", "asm_group_id", "template_id", "originating_ip", "reason", "outbound_ip", "outbound_ip_type", "mx",
          "attempt", "url"]
T0 = 1759795200  # 2025-10-07T00:00:00Z


def row(ts, n, event="processed", email=None, ip="203.0.113.9", subject="Invoice", reason="", url="", key=""):
    """One SYNTHETIC activity row in the documented column order."""
    return [str(ts), f"m{n:06d}.f.0", event, key, f"r{n // 10:05d}", "", subject, "billing@brand.example",
            email or f"user{n}@dom{n % 3}.example", "", "", ip if event == "processed" else "", reason, "", "", "",
            "", url]


def write_csv(path: Path, rows, header=HEADER, newline="\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator=newline)
        w.writerow(header)
        w.writerows(rows)
    return path


def new_case(tmp_path, name="case") -> Path:
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    return root


def intake(root, *files, **kw):
    argv = ["intake", str(root), *map(str, files), "--source", kw.pop("source", "sendgrid-activity-csv")]
    for k, v in kw.items():
        if isinstance(v, (list, tuple)):
            for item in v:
                argv += [f"--{k.replace('_', '-')}", item]
        else:
            argv += [f"--{k.replace('_', '-')}", str(v)]
    return main(argv)


def report(root) -> dict:
    assert main(["sendgrid", "report", str(root)]) == 0
    js = sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1]
    return json.loads(js.read_text(encoding="utf-8"))


def store(root):
    return duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)


# ----- column mapping and timestamps -----------------------------------------------------------------------------

def test_map_columns_aliases_overrides_and_errors():
    mapping, notes = map_columns(["Processed", "Event", "To Email", "Client IP", "Other"], {})
    assert mapping["ts"] == "Processed" and mapping["email"] == "To Email" and mapping["originating_ip"] == "Client IP"
    assert notes["Other"].startswith("not mapped")
    mapping, _ = map_columns(["when", "event"], {"when": "ts"})
    assert mapping["ts"] == "when"
    with pytest.raises(ValueError):
        map_columns(["a"], {"missing": "ts"})
    with pytest.raises(ValueError):
        map_columns(["a"], {"a": "no_such_field"})


def test_timestamp_variants_parse_to_utc_and_flag_assumptions(tmp_path):
    root = new_case(tmp_path)
    values = ["1759795200", "1759795200123", "1759795200.5", "2025-10-07T00:00:02Z", "2025-10-07T02:00:03+02:00",
              "2025-10-07 00:00:04", "not a time", ""]
    rows = [row(v, i) for i, v in enumerate(values)]
    f = write_csv(root / "evidence" / "ts.csv", rows)
    assert intake(root, f) == 0
    with store(root) as con:
        got = con.execute("SELECT ts_raw, strftime(ts_utc, '%Y-%m-%dT%H:%M:%S.%f'), ts_precision, ts_assumed_tz "
                          "FROM sg_event ORDER BY ordinal").fetchall()
    assert got[0][1:] == ("2025-10-07T00:00:00.000000", "s", False)
    assert got[1][1:] == ("2025-10-07T00:00:00.123000", "ms", False)
    assert got[2][1:] == ("2025-10-07T00:00:00.500000", "subsecond", False)
    assert got[3][1:] == ("2025-10-07T00:00:02.000000", "s", False)
    assert got[4][1:] == ("2025-10-07T00:00:03.000000", "s", False)   # offset converted to UTC
    assert got[5][1:] == ("2025-10-07T00:00:04.000000", "s", True)    # no offset: assumed UTC and flagged
    assert got[6][1] is None and got[7][1] is None                     # never silently turned into a time


def test_assume_tz_converts_naive_timestamps(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "ny.csv", [row("2025-10-07 00:00:00", 1)])
    assert intake(root, f, assume_tz="America/New_York") == 0
    with store(root) as con:
        ts = con.execute("SELECT strftime(ts_utc, '%Y-%m-%dT%H:%M:%S') FROM sg_event").fetchone()[0]
    assert ts == "2025-10-07T04:00:00"


# ----- intake: rejects, field states, custody ---------------------------------------------------------------------

def test_malformed_records_are_kept_and_reported_not_dropped(tmp_path):
    root = new_case(tmp_path)
    f = root / "evidence" / "bad.csv"
    write_csv(f, [row(T0, 1), row(T0 + 1, 2)])
    with open(f, "a", encoding="utf-8") as fh:
        fh.write("garbage,with,far,too,many,columns,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n")
    assert intake(root, f) == 0
    data = report(root)
    cov = data["coverage"][0]
    assert cov["records_parsed"] == 2 and cov["records_rejected"] == 1
    assert cov["rejected_lines"][0]["record_number"] == 4
    assert any("could not be parsed" in x for x in cov["findings"])
    with store(root) as con:
        assert "garbage" in con.execute("SELECT csv_line FROM sg_reject").fetchone()[0]


def test_empty_and_absent_fields_are_distinguished(tmp_path):
    root = new_case(tmp_path)
    f1 = write_csv(root / "evidence" / "with_key_col.csv", [row(T0, 1), row(T0 + 1, 2, key="KEYID1")])
    hdr = [h for h in HEADER if h != "api_key_id"]
    rows = [[v for h, v in zip(HEADER, row(T0 + 2, 3)) if h != "api_key_id"]]
    f2 = write_csv(root / "evidence" / "no_key_col.csv", rows, header=hdr)
    assert intake(root, f1) == 0 and intake(root, f2) == 0
    data = report(root)
    pop1 = data["coverage"][0]["field_population"][0]["fields"]["api_key_id"]
    pop2 = data["coverage"][1]["field_population"][0]["fields"]["api_key_id"]
    assert pop1 == {"state": "present", "populated": 1, "empty": 1}
    assert pop2 == {"state": "not_in_export"}
    assert "api_key_id" in data["coverage"][1]["fields_not_in_export"]


def test_expected_hash_mismatch_and_duplicate_intake_are_refused(tmp_path, capsys):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0, 1)])
    assert intake(root, f, expected_sha256="0" * 64) == 3
    assert "does not match" in capsys.readouterr().err
    assert intake(root, f) == 0
    copy = write_csv(root / "evidence" / "copy.csv", [row(T0, 1)])
    assert intake(root, copy) == 3
    assert "already in the case" in capsys.readouterr().err


def test_missing_timestamp_column_and_utf16_give_clear_errors(tmp_path, capsys):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "nots.csv", [["x", "y"]], header=["a", "b"])
    assert intake(root, f) == 3
    assert "no timestamp column" in capsys.readouterr().err
    u = root / "evidence" / "u16.csv"
    u.write_bytes(",".join(HEADER).encode("utf-16"))
    assert intake(root, u) == 3
    assert "UTF-16" in capsys.readouterr().err


def test_record_ids_are_deterministic_across_cases(tmp_path):
    ids = []
    for name in ("one", "two"):
        root = new_case(tmp_path, name)
        f = root / "evidence" / "fx.csv"
        f.write_bytes(FIXTURE.read_bytes())
        assert intake(root, f) == 0
        with store(root) as con:
            ids.append(con.execute("SELECT record_id, row_sha256 FROM sg_event ORDER BY ordinal").fetchall())
    assert ids[0] == ids[1] and len(ids[0]) == 6


def test_gzip_and_zip_inputs_with_unsafe_member_names(tmp_path):
    root = new_case(tmp_path)
    gz = root / "evidence" / "a.csv.gz"
    with gzip.open(gz, "wb") as g:
        g.write(FIXTURE.read_bytes())
    assert intake(root, gz) == 0
    zp = root / "evidence" / "b.zip"
    other = write_csv(tmp_path / "other.csv", [row(T0 + 100, 9)])
    with zipfile.ZipFile(zp, "w") as z:
        z.write(other, "../../escape/evil.csv")
        z.writestr("notes.txt", "not parsed")
    assert intake(root, zp) == 0
    case = Case.open(root)
    roles = [e["role"] for e in case.evidence]
    assert roles == ["parsed", "container", "parsed", "member-not-parsed"]
    extracted = Path(case.evidence[2]["extracted_path"])
    assert extracted.is_relative_to(case.analysis_dir / "extracted")
    assert not (tmp_path / "escape").exists()
    assert case.evidence[0]["records_parsed"] == 6 and case.evidence[2]["records_parsed"] == 1


# ----- coverage logic ---------------------------------------------------------------------------------------------

def test_cap_with_start_of_window_kept_reports_missing_end(tmp_path, monkeypatch):
    monkeypatch.setattr(sg_analyze, "ACTIVITY_CSV_CAP", 10)
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "first.csv", [row(T0 + 60 * i, i) for i in range(10)])
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-08T00:00:00Z",
                  filter="api key: dev") == 0
    cov = report(root)["coverage"][0]
    assert cov["cap"] == "equal"
    assert cov["edges"]["missing"] == "end"
    assert any("covers the START" in x for x in cov["findings"])
    assert cov["filter"] == "api key: dev"


def test_cap_with_end_of_window_kept_reports_missing_start(tmp_path, monkeypatch):
    monkeypatch.setattr(sg_analyze, "ACTIVITY_CSV_CAP", 10)
    root = new_case(tmp_path)
    end = T0 + 86400
    f = write_csv(root / "evidence" / "last.csv", [row(end - 60 * i, i) for i in range(10)])
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-08T00:00:00Z") == 0
    cov = report(root)["coverage"][0]
    assert cov["edges"]["missing"] == "start"
    assert cov["sort_order"] == "descending by time"


def test_no_requested_window_is_not_evaluable(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0, 1)])
    assert intake(root, f) == 0
    assert report(root)["coverage"][0]["edges"]["missing"] == "not evaluable"


def test_overlapping_slices_are_deduplicated_but_identical_rows_in_one_file_are_kept(tmp_path):
    root = new_case(tmp_path)
    a = [row(T0 + i, i) for i in range(0, 6)]
    b = [row(T0 + i, i) for i in range(4, 10)]          # rows 4 and 5 overlap with slice a
    a.append(row(T0 + 5, 5))                            # an identical row twice inside slice a
    fa = write_csv(root / "evidence" / "a.csv", a)
    fb = write_csv(root / "evidence" / "b.csv", b)
    assert intake(root, fa) == 0 and intake(root, fb) == 0
    data = report(root)
    cf = data["cross_file"]
    assert cf["exact_duplicates_removed"] == [{"evidence_id": 2, "duplicate_of_evidence_id": 1, "records": 2}]
    assert cf["identical_records_within_files_kept"] == 1
    assert data["summary"]["totals"]["records"] == 7 + 6 - 2
    assert cf["time_overlaps"][0]["evidence_ids"] == [1, 2]


def test_empty_minutes_inside_the_span_are_listed(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "g.csv", [row(T0, 1), row(T0 + 60, 2), row(T0 + 300, 3)])
    assert intake(root, f) == 0
    gaps = report(root)["coverage"][0]["empty_minute_ranges"]
    assert gaps == [{"from_utc": "2025-10-07T00:02:00Z", "to_utc": "2025-10-07T00:05:00Z", "minutes": 3}]


def test_summary_counts_and_citations(tmp_path):
    root = new_case(tmp_path)
    f = root / "evidence" / "fx.csv"
    f.write_bytes(FIXTURE.read_bytes())
    assert intake(root, f) == 0
    s = report(root)["summary"]
    t = s["totals"]
    assert t["records"] == 6 and t["messages"] == 3 and t["messages_processed"] == 3
    assert t["request_keys"] == 2 and t["request_key_basis"].startswith("recv_message_id")
    assert t["recipients"] == 3
    assert s["citations"]["first_processed"]["ordinal"] == 1
    assert s["citations"]["last_processed"]["originating_ip"] == "192.0.2.44"
    ips = {r["ip"]: r for r in s["originating_ips"]}
    assert ips["203.0.113.10"]["processed"] == 2 and ips["192.0.2.44"]["processed"] == 1
    assert s["link_domains"][0]["url_domain"] == "login-verify.example"
    assert s["recipients_per_request"]["max"] == 2


def test_stats_reconciliation(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(5)])
    stats = root / "evidence" / "stats.json"
    stats.write_text(json.dumps([{"date": "2025-10-07", "stats": [{"metrics": {"processed": 9, "requests": 9,
                                                                               "delivered": 8}}]}]))
    assert intake(root, f) == 0
    assert intake(root, stats, source="sendgrid-stats-json") == 0
    rec = report(root)["reconciliation"]["rows"][0]
    assert rec["stats_processed"] == 9 and rec["activity_processed_messages"] == 5 and rec["processed_delta"] == 4
    assert rec["activity_day_coverage"].startswith("partial")


def test_stats_error_body_is_refused(tmp_path, capsys):
    root = new_case(tmp_path)
    bad = root / "evidence" / "err.json"
    bad.write_text(json.dumps({"errors": [{"message": "access forbidden"}]}))
    assert intake(root, bad, source="sendgrid-stats-json") == 3
    assert "error body" in capsys.readouterr().err


# ----- report safety ------------------------------------------------------------------------------------------------

def test_no_recipient_address_reaches_any_output(tmp_path):
    root = new_case(tmp_path)
    f = root / "evidence" / "fx.csv"
    f.write_bytes(FIXTURE.read_bytes())
    extra = write_csv(tmp_path / "x.csv", [row(T0 + 500, 77, subject="Hi dave@secret-recipient.example",
                                               email="dave@secret-recipient.example")])
    f2 = root / "evidence" / "x.csv"
    f2.write_bytes(extra.read_bytes())
    assert intake(root, f) == 0 and intake(root, f2) == 0
    report(root)
    recipients = ["alice@recipient-one.example", "bob@recipient-two.example", "carol@recipient-one.example",
                  "dave@secret-recipient.example", "carol%40recipient-one.example"]
    outputs = list((root / "reports").glob("*")) + list((root / "analysis" / "valkyrie" / "results").rglob("*.csv"))
    assert outputs
    for p in outputs:
        text = p.read_text(encoding="utf-8")
        for r in recipients:
            assert r not in text, f"{r} leaked into {p.name}"


def test_csv_formula_injection_and_markdown_escaping(tmp_path):
    root = new_case(tmp_path)
    evil = '=HYPERLINK("http://x.example","a")|`code`‮\nnext'
    f = write_csv(root / "evidence" / "e.csv", [row(T0, 1, subject=evil)])
    assert intake(root, f) == 0
    report(root)
    res = next((root / "analysis" / "valkyrie" / "results").glob("sendgrid-*"))
    with open(res / "subjects.csv", newline="", encoding="utf-8") as fh:
        subj = list(csv.DictReader(fh))[0]["subject"]
    assert subj.startswith("'=")
    md = next((root / "reports").glob("*.md")).read_text(encoding="utf-8")
    line = next(x for x in md.splitlines() if "HYPERLINK" in x)
    assert "\\|" in line and "`code`" not in line and "‮" not in md


# ----- integrity --------------------------------------------------------------------------------------------------

def test_guard_refuses_evidence_and_symlinked_output_dirs(tmp_path):
    root = new_case(tmp_path)
    case = Case.open(root)
    with pytest.raises(CaseError):
        case.guard_output(root / "evidence" / "x.txt")
    with pytest.raises(CaseError):
        case.guard_output(tmp_path / "elsewhere.txt")
    other = new_case(tmp_path, "other")
    (other / "reports").rmdir()
    (other / "reports").symlink_to(other / "evidence")
    with pytest.raises(CaseError):
        Case.open(other).guard_output(other / "reports" / "r.md")


def test_evidence_inside_output_dirs_is_refused(tmp_path, capsys):
    root = new_case(tmp_path)
    f = write_csv(root / "reports" / "a.csv", [row(T0, 1)])
    assert intake(root, f) == 3
    assert "move it to" in capsys.readouterr().err


def test_verify_detects_tampering(tmp_path, capsys):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0, 1)])
    assert intake(root, f) == 0
    report(root)
    assert main(["verify", str(root)]) == 0
    md = next((root / "reports").glob("*.md"))
    md.write_text(md.read_text() + "edited\n")
    assert main(["verify", str(root)]) == 1
    assert "output changed" in capsys.readouterr().out
    md.unlink()
    f.write_text(f.read_text() + "1759795999,x,processed,,,,,,,,,,,,,,,\n")
    assert main(["verify", str(root)]) == 1
    out = capsys.readouterr().out
    assert "SHA-256 is now" in out


def test_audit_chain_detects_edits(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0, 1)])
    assert intake(root, f) == 0
    log = root / "logs" / "valkyrie-audit.jsonl"
    assert audit.verify(log)[0]
    lines = log.read_text().splitlines()
    entry = json.loads(lines[1])
    entry["argv"] = ["tampered"]
    lines[1] = json.dumps(entry)
    log.write_text("\n".join(lines) + "\n")
    ok, _, problems = audit.verify(log)
    assert not ok and any("hash does not match" in p for p in problems)


def test_evidence_files_are_never_modified(tmp_path):
    root = new_case(tmp_path)
    f = root / "evidence" / "fx.csv"
    f.write_bytes(FIXTURE.read_bytes())
    os.chmod(f, stat.S_IRUSR | stat.S_IRGRP)
    before = (f.read_bytes(), f.stat().st_mtime_ns)
    assert intake(root, f) == 0
    report(root)
    assert main(["verify", str(root)]) == 0
    assert (f.read_bytes(), f.stat().st_mtime_ns) == before
    assert not Case.open(root).evidence[0]["writable_at_intake"]
