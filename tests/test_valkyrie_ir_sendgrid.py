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
OK = (0, 1)  # done, or done with warnings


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
        if v is True:
            argv.append(f"--{k.replace('_', '-')}")
        elif isinstance(v, (list, tuple)):
            for item in v:
                argv += [f"--{k.replace('_', '-')}", item]
        else:
            argv += [f"--{k.replace('_', '-')}", str(v)]
    return main(argv)


def report(root) -> dict:
    assert main(["sendgrid", "report", str(root)]) in OK   # 1 when section 1 lists a coverage problem
    js = sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1]
    return json.loads(js.read_text(encoding="utf-8"))


def store(root):
    return duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)


# ----- column mapping and timestamps -----------------------------------------------------------------------------

def test_map_columns_aliases_overrides_and_errors():
    mapping, notes, dups = map_columns(["Processed", "Event", "To Email", "Client IP", "Other"], {})
    assert mapping["ts"] == ("Processed", 0) and mapping["email"] == ("To Email", 2)
    assert mapping["originating_ip"] == ("Client IP", 3)
    assert notes["Other"].startswith("not mapped") and dups == []
    mapping, _, _ = map_columns(["when", "event"], {"when": "ts"})
    assert mapping["ts"] == ("when", 0)
    mapping, _, dups = map_columns(["processed", "email", "email"], {})
    assert mapping["email"] == ("email", 1) and dups == ["email"]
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
    assert intake(root, f) in OK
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
    assert intake(root, f, assume_tz="America/New_York") in OK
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
    assert intake(root, f) in OK
    data = report(root)
    cov = data["coverage"][0]
    assert cov["records_parsed"] == 2 and cov["records_rejected"] == 1
    assert cov["rejected_lines"][0]["csv_line"] == 4
    assert any("could not be parsed" in x for x in cov["findings"])
    with store(root) as con:
        assert "garbage" in con.execute("SELECT csv_line FROM sg_reject").fetchone()[0]


def test_empty_and_absent_fields_are_distinguished(tmp_path):
    root = new_case(tmp_path)
    f1 = write_csv(root / "evidence" / "with_key_col.csv", [row(T0, 1), row(T0 + 1, 2, key="KEYID1")])
    hdr = [h for h in HEADER if h != "api_key_id"]
    rows = [[v for h, v in zip(HEADER, row(T0 + 2, 3)) if h != "api_key_id"]]
    f2 = write_csv(root / "evidence" / "no_key_col.csv", rows, header=hdr)
    assert intake(root, f1) in OK and intake(root, f2) in OK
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
    assert intake(root, f) in OK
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
        assert intake(root, f) in OK
        with store(root) as con:
            ids.append(con.execute("SELECT record_id, row_sha256 FROM sg_event ORDER BY ordinal").fetchall())
    assert ids[0] == ids[1] and len(ids[0]) == 6


def test_gzip_and_zip_inputs_with_unsafe_member_names(tmp_path):
    root = new_case(tmp_path)
    gz = root / "evidence" / "a.csv.gz"
    with gzip.open(gz, "wb") as g:
        g.write(FIXTURE.read_bytes())
    assert intake(root, gz) in OK
    zp = root / "evidence" / "b.zip"
    other = write_csv(tmp_path / "other.csv", [row(T0 + 100, 9)])
    with zipfile.ZipFile(zp, "w") as z:
        z.write(other, "../../escape/evil.csv")
        z.writestr("notes.txt", "not parsed")
    assert intake(root, zp) in OK
    case = Case.open(root)
    roles = [e["role"] for e in case.evidence]
    assert roles == ["parsed", "container", "parsed", "member-not-parsed"]
    extracted = case.resolve(case.evidence[2]["extracted_path"])   # recorded relative to the case root
    assert extracted.is_relative_to(case.analysis_dir / "extracted")
    assert not (tmp_path / "escape").exists()
    assert case.evidence[0]["records_parsed"] == 6 and case.evidence[2]["records_parsed"] == 1


# ----- coverage logic ---------------------------------------------------------------------------------------------

def test_cap_with_start_of_window_kept_reports_missing_end(tmp_path, monkeypatch):
    monkeypatch.setattr(sg_analyze, "ACTIVITY_CSV_CAP", 10)
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "first.csv", [row(T0 + 60 * i, i) for i in range(10)])
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-08T00:00:00Z",
                  filter="api key: dev") in OK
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
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-08T00:00:00Z") in OK
    cov = report(root)["coverage"][0]
    assert cov["edges"]["missing"] == "start"
    assert cov["sort_order"] == "descending by time"


def test_no_requested_window_is_not_evaluable(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0, 1)])
    assert intake(root, f) in OK
    assert report(root)["coverage"][0]["edges"]["missing"] == "not evaluable"


def test_overlapping_slices_are_deduplicated_but_identical_rows_in_one_file_are_kept(tmp_path):
    root = new_case(tmp_path)
    a = [row(T0 + i, i) for i in range(0, 6)]
    b = [row(T0 + i, i) for i in range(4, 10)]          # rows 4 and 5 overlap with slice a
    a.append(row(T0 + 5, 5))                            # an identical row twice inside slice a
    fa = write_csv(root / "evidence" / "a.csv", a)
    fb = write_csv(root / "evidence" / "b.csv", b)
    assert intake(root, fa) in OK and intake(root, fb) in OK
    data = report(root)
    cf = data["cross_file"]
    assert cf["exact_duplicates_removed"] == [{"evidence_id": 2, "duplicate_of_evidence_id": 1, "records": 2}]
    assert cf["identical_records_within_files_kept"] == 1
    assert data["summary"]["totals"]["records"] == 7 + 6 - 2
    assert cf["time_overlaps"][0]["evidence_ids"] == [1, 2]


def test_empty_minutes_inside_the_span_are_listed(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "g.csv", [row(T0, 1), row(T0 + 60, 2), row(T0 + 300, 3)])
    assert intake(root, f) in OK
    gaps = report(root)["coverage"][0]["empty_minute_ranges"]
    assert gaps == [{"from_utc": "2025-10-07T00:02:00Z", "to_utc": "2025-10-07T00:05:00Z", "minutes": 3}]


def test_summary_counts_and_citations(tmp_path):
    root = new_case(tmp_path)
    f = root / "evidence" / "fx.csv"
    f.write_bytes(FIXTURE.read_bytes())
    assert intake(root, f) in OK
    s = report(root)["summary"]
    t = s["totals"]
    assert t["records"] == 6 and t["messages"] == 3 and t["messages_processed"] == 3
    assert t["request_keys"] == 2 and t["request_key_basis"].startswith("recv_message_id")
    assert t["recipients"] == 3
    assert s["citations"]["first_processed"]["ordinal"] == 1
    assert s["citations"]["last_processed"]["originating_ip"] == "192.0.2.44"
    ips = {r["ip"]: r for r in s["inventories"]["originating_ips"]["top"]}
    assert ips["203.0.113.10"]["processed"] == 2 and ips["192.0.2.44"]["processed"] == 1
    assert s["inventories"]["link_domains"]["top"][0]["url_domain"] == "login-verify.example"
    assert s["recipients_per_request"]["max"] == 2


def test_stats_reconciliation(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(5)])
    stats = root / "evidence" / "stats.json"
    stats.write_text(json.dumps([{"date": "2025-10-07", "stats": [{"metrics": {"processed": 9, "requests": 9,
                                                                               "delivered": 8}}]}]))
    assert intake(root, f) in OK
    assert intake(root, stats, source="sendgrid-stats-json") in OK
    rec = report(root)["reconciliation"]["rows"][0]
    assert rec["stats_processed"] == 9 and rec["activity_processed_messages"] == 5 and rec["processed_delta"] == 4
    assert rec["comparison"].startswith("exports cover 1 of 1,440 minutes of this UTC day (whole or in part) and "
                                        "have send events in 1")
    assert rec["activity_minutes_covered"] == 1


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
    assert intake(root, f) in OK and intake(root, f2) in OK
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
    evil = '=HYPERLINK("http://x.example","a")|`code`\u202e\nnext'
    f = write_csv(root / "evidence" / "e.csv", [row(T0, 1, subject=evil)])
    assert intake(root, f) in OK
    report(root)
    res = next((root / "analysis" / "valkyrie" / "results").glob("sendgrid-*"))
    with open(res / "subjects.csv", newline="", encoding="utf-8") as fh:
        subj = list(csv.DictReader(fh))[0]["subject"]
    assert subj.startswith("'=")
    md = next((root / "reports").glob("*.md")).read_text(encoding="utf-8")
    line = next(x for x in md.splitlines() if "HYPERLINK" in x)
    assert "\\|" in line and "`code`" not in line and "\u202e" not in md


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
    assert intake(root, f) in OK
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
    assert intake(root, f) in OK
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
    assert intake(root, f) in OK
    report(root)
    assert main(["verify", str(root)]) == 0
    assert (f.read_bytes(), f.stat().st_mtime_ns) == before
    assert not Case.open(root).evidence[0]["writable_at_intake"]


# ----- further intake, coverage and report cases -----------------------------------------------------------------

def md_text(root) -> str:
    return sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text(encoding="utf-8")


def test_zip_and_its_unzipped_csv_do_not_cancel_each_other(tmp_path):
    root = new_case(tmp_path)
    csvf = write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(30)])
    zp = root / "evidence" / "a.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.write(csvf, "a.csv")
        z.write(csvf, "copy/a.csv")
    assert intake(root, csvf) in OK and intake(root, zp) in OK
    roles = [e["role"] for e in Case.open(root).evidence]
    assert roles == ["parsed", "container", "member-duplicate", "member-duplicate"]
    data = report(root)
    assert data["summary"]["totals"]["records"] == 30
    assert any("was not parsed" in h for h in data["headline"])


def test_zip_member_without_timestamp_column_is_not_parsed_and_can_be_retried(tmp_path, capsys):
    root = new_case(tmp_path)
    good = write_csv(tmp_path / "good.csv", [row(T0 + i, i) for i in range(5)])
    odd = write_csv(tmp_path / "odd.csv", [[str(T0), "processed"]], header=["when_unix", "event"])
    zp = root / "evidence" / "b.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.write(good, "good.csv")
        z.write(odd, "odd.csv")
    assert intake(root, zp) == 1
    assert "no timestamp column" in capsys.readouterr().err
    assert [e["role"] for e in Case.open(root).evidence] == ["container", "parsed", "member-not-parsed"]
    assert intake(root, zp, map=["when_unix=ts"]) in OK          # only the member not yet parsed is read
    ev = Case.open(root).evidence
    assert [e["role"] for e in ev] == ["container", "parsed", "parsed"]
    assert ev[2]["records_parsed"] == 1 and ev[2]["retries"][0]["previous_reason"].startswith("no timestamp")
    assert main(["verify", str(root)]) == 0


def test_unclosed_quote_stops_intake_unless_accepted(tmp_path, capsys):
    root = new_case(tmp_path)
    f = root / "evidence" / "q.csv"
    rows = [row(T0 + i, i) for i in range(20)]
    rows[5][6] = 'broken "quote'
    write_csv(f, rows)
    text = f.read_text().replace('"broken ""quote"', '"broken quote')   # an unescaped, unclosed quote
    f.write_text(text)
    assert intake(root, f) == 3
    assert "unclosed quote" in capsys.readouterr().err
    assert Case.open(root).evidence == []
    assert intake(root, f, accept_unaccounted_lines=True) == 1
    entry = Case.open(root).evidence[0]
    assert entry["lines_unaccounted"] > 0
    assert any("swallowed" in x for x in report(root)["headline"])


def test_no_final_newline_crlf_and_blank_lines_are_accounted(tmp_path):
    root = new_case(tmp_path)
    f = root / "evidence" / "n.csv"
    write_csv(f, [row(T0 + i, i) for i in range(4)], newline="\r\n")
    data = f.read_bytes().rstrip(b"\r\n")
    f.write_bytes(data.replace(b"\r\n", b"\r\n\r\n", 1))
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T00:00:04Z",
                  filter="x") == 1   # writable evidence warning only
    e = Case.open(root).evidence[0]
    assert e["records_parsed"] == 4 and e["lines_unaccounted"] == 0


def test_glob_characters_in_the_file_name_read_only_that_file(tmp_path):
    root = new_case(tmp_path)
    write_csv(root / "evidence" / "export1.csv", [row(T0, 1, ip="203.0.113.66")])
    target = write_csv(root / "evidence" / "export[1].csv", [row(T0, 2, ip="198.51.100.7"),
                                                            row(T0 + 1, 3, ip="198.51.100.7")])
    assert intake(root, target) in OK
    ips = [r["ip"] for r in report(root)["summary"]["inventories"]["originating_ips"]["top"]]
    assert ips == ["198.51.100.7"]


def test_a_data_row_in_place_of_the_header_is_refused(tmp_path, capsys):
    root = new_case(tmp_path)
    f = root / "evidence" / "split.csv"
    with open(f, "w", newline="") as fh:
        csv.writer(fh).writerows([row(T0, 1), row(T0 + 1, 2)])
    assert intake(root, f) == 3
    err = capsys.readouterr().err
    assert "does not look like a header" in err and "@" not in err


def test_edges_use_send_events_not_late_opens(tmp_path, monkeypatch):
    monkeypatch.setattr(sg_analyze, "ACTIVITY_CSV_CAP", 12)
    root = new_case(tmp_path)
    rows = [row(T0 + 60 * i, i) for i in range(10)] + [row(T0 + 79200, 50, event="open"),
                                                       row(T0 + 86000, 51, event="click")]
    f = write_csv(root / "evidence" / "late.csv", rows)
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-08T00:00:00Z",
                  filter="k") in OK
    cov = report(root)["coverage"][0]
    assert cov["edges"]["missing"] == "end" and cov["last_utc"] == "2025-10-07T00:09:00Z"
    assert cov["edges"]["non_send_events_after_last_send"] == 2


def test_a_missing_slice_between_exports_is_reported(tmp_path):
    root = new_case(tmp_path)
    a = write_csv(root / "evidence" / "a.csv", [row(T0 + 60 * i, i) for i in range(15)])
    c = write_csv(root / "evidence" / "c.csv", [row(T0 + 1800 + 60 * i, 100 + i) for i in range(15)])
    assert intake(root, a, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T00:15:00Z",
                  filter="k") in OK
    assert intake(root, c, requested_start="2025-10-07T00:30:00Z", requested_end="2025-10-07T00:45:00Z",
                  filter="k") in OK
    data = report(root)
    cf = data["cross_file"]
    assert cf["unrequested_ranges"] == [{"from_utc": "2025-10-07T00:15:00Z", "to_utc": "2025-10-07T00:30:00Z",
                                         "minutes": 15}]
    assert {"from_utc": "2025-10-07T00:15:00Z", "to_utc": "2025-10-07T00:30:00Z", "minutes": 15} in \
        cf["combined_empty_minute_ranges"]
    assert any("Across all exports" in h for h in data["headline"])
    assert any(h["hour"] == "2025-10-07T00:00:00Z" for h in data["summary"]["hourly"])


def test_repeated_stats_pulls_are_not_summed(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(5)])
    s1 = root / "evidence" / "s1.json"
    s1.write_text(json.dumps([{"date": "2025-10-07", "stats": [{"metrics": {"processed": 600}}]}]))
    s2 = root / "evidence" / "s2.json"
    s2.write_text(json.dumps([{"date": "2025-10-07", "stats": [{"metrics": {"processed": 1400}}]}]))
    assert intake(root, f) in OK
    assert intake(root, s1, source="sendgrid-stats-json") in OK
    assert intake(root, s2, source="sendgrid-stats-json") in OK
    rec = report(root)["reconciliation"]
    assert rec["rows"][0]["stats_processed"] == 1400
    assert rec["conflicts"][0]["values"] == [{"value": 600, "evidence_id": 2, "collected_utc": None},
                                             {"value": 1400, "evidence_id": 3, "collected_utc": None}]


def test_subuser_stats_are_not_compared_with_the_whole_account(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(5)])
    st = root / "evidence" / "sub.json"
    st.write_text(json.dumps([{"date": "2025-10-07", "stats": [
        {"type": "subuser", "name": "alice", "metrics": {"processed": 2}}]}]))
    assert intake(root, f) in OK and intake(root, st, source="sendgrid-stats-json") in OK
    r = report(root)["reconciliation"]["rows"][0]
    assert r["activity_processed_messages"] is None and r["comparison"].startswith("not comparable")


def test_without_an_event_column_send_figures_are_not_evaluable(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "s.csv", [[str(T0 + i), f"m{i}.x", "delivered", f"u{i}@d.example",
                                                 "203.0.113.1"] for i in range(3)],
                  header=["processed", "message_id", "status", "email", "originating_ip"])
    assert intake(root, f) == 1
    data = report(root)
    assert any("no event column" in x for x in data["coverage"][0]["findings"])
    assert "not evaluable" in md_text(root)


def test_absent_columns_say_not_in_this_export(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "s.csv", [[str(T0), "processed", "u@d.example", "203.0.113.1"]],
                  header=["Processed", "Event", "Email", "Sender IP Address"])
    assert intake(root, f) == 1
    report(root)
    md = md_text(root)
    assert "Originating IPs (the client that made the send request). Not in this export" in md


def test_zone_suffixes_and_numeric_formats(tmp_path):
    root = new_case(tmp_path)
    values = ["2025-10-07 00:00:01 UTC", "2025-10-07 00:00:02 GMT", "20251007000003", "175979520012",
              "2025-10-07 00:00:04 PST"]
    f = write_csv(root / "evidence" / "z.csv", [row(v, i) for i, v in enumerate(values)])
    assert intake(root, f, assume_tz="America/New_York") in OK
    with store(root) as con:
        got = con.execute("SELECT strftime(ts_utc, '%H:%M:%S'), ts_assumed_tz FROM sg_event ORDER BY ordinal").fetchall()
    assert got[0] == ("00:00:01", False) and got[1] == ("00:00:02", False)
    assert got[2] == ("04:00:03", True)          # compact local time, read in the assumed zone and flagged
    assert got[3] == (None, False) and got[4] == (None, False)


def test_per_recipient_bounce_reasons_group_after_redaction(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + i, i, event="bounce", reason=f"550 5.1.1 <user{i}@x.example>: rejected") for i in range(40)]
    f = write_csv(root / "evidence" / "b.csv", rows)
    assert intake(root, f) in OK
    reasons = report(root)["summary"]["inventories"]["reasons"]
    assert reasons["total"] == 1 and reasons["top"][0]["records"] == 40
    assert reasons["top"][0]["reason"] == "550 5.1.1 <<email>>: rejected"


def test_from_address_equal_to_a_recipient_is_withheld(tmp_path):
    root = new_case(tmp_path)
    r = row(T0, 1, email="victim@corp.example")
    r[7] = "Victim <victim@corp.example>"
    f = write_csv(root / "evidence" / "f.csv", [r])
    assert intake(root, f) in OK
    report(root)
    assert "victim@corp.example" not in md_text(root)


def test_empty_case_report_flags_no_activity(tmp_path):
    root = new_case(tmp_path)
    assert main(["sendgrid", "report", str(root)]) == 1
    assert "No activity export has been parsed" in md_text(root)


def test_reports_are_reproducible(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + i, i, ip=f"203.0.113.{i % 7}", email=f"u{i}@d{i % 11}.example") for i in range(300)]
    f = write_csv(root / "evidence" / "r.csv", rows)
    assert intake(root, f) in OK
    report(root)
    first = {p.name: p.read_bytes() for p in next((root / "analysis/valkyrie/results").glob("sendgrid-*")).iterdir()}
    import time
    time.sleep(1.1)
    report(root)
    runs = sorted((root / "analysis/valkyrie/results").glob("sendgrid-*"))
    second = {p.name: p.read_bytes() for p in runs[-1].iterdir()}
    assert first == second


def test_verify_detects_store_tampering_and_unrecorded_files(tmp_path, capsys):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(5)])
    assert intake(root, f) in OK
    report(root)
    assert main(["verify", str(root)]) == 0
    capsys.readouterr()
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"))
    con.execute("UPDATE sg_event SET originating_ip = '192.0.2.66'")
    con.close()
    (root / "reports" / "fake.md").write_text("fabricated")
    assert main(["verify", str(root)]) == 1
    out = capsys.readouterr().out
    assert "originating_ip IS DISTINCT FROM" in out and "not recorded by any audit entry" in out


def test_expect_head_detects_a_truncated_audit_log(tmp_path, capsys):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0, 1)])
    assert intake(root, f) in OK
    log = root / "logs" / "valkyrie-audit.jsonl"
    head = json.loads(log.read_text().splitlines()[-1])["hash"]
    log.write_text(log.read_text().splitlines()[0] + "\n")
    assert main(["verify", str(root), "--expect-head", head]) == 1
    assert "is not in the chain" in capsys.readouterr().out


def test_annotate_records_the_window_and_hand_edits_are_refused(tmp_path, capsys):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0, 1)])
    assert intake(root, f) in OK
    assert main(["evidence", "annotate", str(root), "1", "--requested-start", "2025-10-07T00:00:00Z",
                 "--requested-end", "2025-10-07T01:00:00Z", "--filter", "api key dev"]) == 0
    e = Case.open(root).evidence[0]
    assert e["requested_end"] == "2025-10-07T01:00:00Z" and e["filter"] == "api key dev"
    assert "evidence annotate" in (root / "logs" / "valkyrie-audit.jsonl").read_text()
    manifest = root / "case.json"
    manifest.write_text(manifest.read_text().replace("api key dev", "api key prod"))
    assert main(["sendgrid", "report", str(root)]) == 3
    assert "changed outside valkyrie-ir" in capsys.readouterr().err


def test_show_prints_the_verbatim_record(tmp_path, capsys):
    root = new_case(tmp_path)
    f = root / "evidence" / "fx.csv"
    f.write_bytes(FIXTURE.read_bytes())
    assert intake(root, f) in OK
    rid = report(root)["summary"]["citations"]["first_processed"]["record_id"]
    capsys.readouterr()
    assert main(["show", str(root), rid[:12]]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["record"]["originating_ip"] == "203.0.113.10" and out["parsed_record"] == 1


def test_latin1_encoding_option(tmp_path):
    root = new_case(tmp_path)
    f = root / "evidence" / "l1.csv"
    write_csv(f, [row(T0, 1, subject="Facture réglée")])
    f.write_bytes(f.read_text(encoding="utf-8").encode("latin-1"))
    assert intake(root, f, encoding="latin-1") in OK
    subj = report(root)["summary"]["inventories"]["subjects"]["top"][0]["subject"]
    assert subj == "Facture réglée"


def test_top_must_be_positive():
    with pytest.raises(SystemExit) as e:
        main(["sendgrid", "report", "x", "--top", "-1"])
    assert e.value.code == 2


def test_case_init_refuses_a_directory_that_already_holds_files(tmp_path, capsys):
    d = tmp_path / "incident"
    d.mkdir()
    (d / "export.csv").write_text("x")
    assert main(["case", "init", str(d)]) == 3
    assert "not empty" in capsys.readouterr().err
