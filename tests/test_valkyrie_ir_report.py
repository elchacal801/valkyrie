"""Tests for the SendGrid report and analysis.

Every input here is a small SYNTHETIC CSV or Stats API JSON built inline; none is a capture of real SendGrid output.
"""

import csv
import json
from datetime import datetime, timezone

import pytest

duckdb = pytest.importorskip("duckdb")

from tests.test_valkyrie_ir_sendgrid import (  # noqa: E402
    HEADER, OK, T0, intake, md_text, new_case, report, row, write_csv)
from valkyrie_ir import cli  # noqa: E402
from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import analyze as sg_analyze  # noqa: E402
from valkyrie_ir.sendgrid.report import clean  # noqa: E402

DAY = "2025-10-07"
W0, W1 = "2025-10-07T00:00:00Z", "2025-10-07T01:00:00Z"


def results(root):
    return sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-*"))[-1]


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.reader(f))


def all_output_text(root) -> str:
    files = list((root / "reports").glob("*")) + list((root / "analysis" / "valkyrie" / "results").rglob("*.csv"))
    return "".join(p.read_text(encoding="utf-8") for p in files)


def stats_file(root, name, days):
    """SYNTHETIC Stats API body: [(date, processed), ...] or [(date, type, name, processed), ...]."""
    body = []
    for d in days:
        if len(d) == 2:
            body.append({"date": d[0], "stats": [{"metrics": {"processed": d[1]}}]})
        else:
            body.append({"date": d[0], "stats": [{"type": d[1], "name": d[2], "metrics": {"processed": d[3]}}]})
    p = root / "evidence" / name
    p.write_text(json.dumps(body))
    return p


# ----- implausible timestamps and bounded series --------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["9999999999", "0001-01-01T00:00:00Z", "1970-01-01T00:00:00Z"])
def test_an_implausible_timestamp_does_not_blow_up_the_series(tmp_path, bad):
    root = new_case(tmp_path)
    rows = [row(T0 + 60 * i, i) for i in range(5)] + [row(bad, 99)]
    f = write_csv(root / "evidence" / "a.csv", rows)
    assert intake(root, f, requested_start=W0, requested_end=W1, filter="k") in OK
    data = report(root)
    cov = data["coverage"][0]
    assert cov["ts_implausible"] == 1 and cov["ts_unparsed"] == 0
    assert cov["implausible_records"][0]["parsed_record"] == 6
    assert cov["first_utc"] == "2025-10-07T00:00:00Z" and cov["last_utc"] == "2025-10-07T00:04:00Z"
    assert len(data["summary"]["hourly"]) == 1 and data["summary"]["series"]["note"] is None
    assert data["summary"]["totals"]["records_with_implausible_time"] == 1
    res = results(root)
    assert len(read_csv(res / "minute_series.csv")) == 61          # header + the 60 minutes of the window
    assert len(read_csv(res / "implausible_timestamps.csv")) == 2
    js = sorted((root / "reports").glob("*.json"))[-1]
    assert js.stat().st_size < 200_000
    assert any("implausible" in h for h in data["headline"])
    assert "Records with an implausible timestamp" in md_text(root)


def test_implausible_times_an_intake_stored_without_a_time_are_counted_from_the_manifest(tmp_path):
    """An intake may store implausible times as NULL and count them (ts_implausible); the report must not call them
    unparseable or lose them."""
    from valkyrie_ir import store
    from valkyrie_ir.case import Case
    root = new_case(tmp_path)
    rows = [row(T0 + 60 * i, i) for i in range(5)] + [row("9999999999", 99)]
    assert intake(root, write_csv(root / "evidence" / "a.csv", rows), filter="k") in OK
    case = Case.open(root)
    con = store.connect(case)
    try:
        con.execute("UPDATE sg_event SET ts_utc = NULL WHERE ordinal = 6")   # what such an intake stores
        case.evidence[0]["ts_implausible"] = 1                               # and records (in memory only)
        a = sg_analyze.analyze(case, con)
    finally:
        con.close()
    cov = a["coverage"][0]
    assert cov["ts_implausible"] == 1 and cov["ts_unparsed"] == 0
    assert [r["parsed_record"] for r in cov["implausible_records"]] == [6]    # re-read from ts_raw to be listed
    assert cov["implausible_records"][0]["ts_raw"] == "9999999999"
    assert a["summary"]["totals"]["records_without_time"] == 1


def test_a_plausible_outlier_keeps_the_missing_slice_check(tmp_path):
    """Two slices without windows, one with a stray 2015 row: the 4 h 50 min gap between them is still reported."""
    root = new_case(tmp_path)
    a = [row(T0 + 60 * i, i) for i in range(10)]
    b = [row(T0 + 5 * 3600 + 60 * i, 100 + i) for i in range(10)] + [row("2015-01-01T00:00:00Z", 200)]
    assert intake(root, write_csv(root / "evidence" / "a.csv", a), filter="k") in OK
    assert intake(root, write_csv(root / "evidence" / "b.csv", b), filter="k") in OK
    data = report(root)
    cf = data["cross_file"]
    assert cf["combined_check"]["state"] == "done"
    assert {"from_utc": "2025-10-07T00:10:00Z", "to_utc": "2025-10-07T05:00:00Z", "minutes": 290} in \
        cf["combined_empty_minute_ranges"]
    s = data["summary"]["series"]
    assert s["from_utc"] == "2025-10-07T00:00:00Z" and "most records" in s["bounded_by"]
    assert len(data["summary"]["hourly"]) == 7                    # 6 zero-filled hours + the 2015 hour
    assert any("zero-filled only over" in h for h in data["headline"])


def test_a_long_hourly_series_is_shown_per_day(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + 3600 * 6 * i, i) for i in range(41)]           # 10 days, every 6 hours
    assert intake(root, write_csv(root / "evidence" / "a.csv", rows), filter="k") in OK
    data = report(root)
    assert data["summary"]["hourly"] is None
    assert len(data["summary"]["daily"]) == 11 and data["summary"]["series"]["hours"] == 241
    assert len(read_csv(results(root) / "hourly.csv")) == 242
    md = md_text(root)
    assert "Per day (UTC)" in md and "| 2025-10-07 | 4 | 4 |" in md


# ----- stats reconciliation ------------------------------------------------------------------------------------------

def test_global_stats_are_not_double_counted_across_subuser_layouts(tmp_path):
    root = new_case(tmp_path)
    plain = [row(T0 + 60 * i, i) for i in range(5)]
    with_sub = [r + ["alice"] for r in plain]
    assert intake(root, write_csv(root / "evidence" / "console.csv", plain), filter="k") in OK
    assert intake(root, write_csv(root / "evidence" / "bulk.csv", with_sub, header=HEADER + ["subuser"]),
                  filter="k") in OK
    assert intake(root, stats_file(root, "s.json", [(DAY, 10)]), source="sendgrid-stats-json") in OK
    data = report(root)
    r = data["reconciliation"]["rows"][0]
    assert r["activity_processed_messages"] == 5 and r["processed_delta"] == 5
    assert any("hold 5 (50.0%)" in h for h in data["headline"])


def test_stats_without_a_message_id_column_are_not_evaluable(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [[f"{DAY}T00:0{i}:00Z", "processed", f"u{i}@d.example", "hi"]
                                                for i in range(3)], header=["processed", "event", "email", "subject"])
    assert intake(root, f) == 1
    assert intake(root, stats_file(root, "s.json", [(DAY, 14_000_000)]), source="sendgrid-stats-json") in OK
    data = report(root)
    r = data["reconciliation"]["rows"][0]
    assert r["activity_processed_messages"] is None and "processed_delta" not in r
    assert r["comparison"].startswith("not evaluable: no message_id column")
    assert not any("hold 0" in h for h in data["headline"])
    assert any("cannot be compared" in h for h in data["headline"])


def test_an_export_without_message_ids_makes_the_count_a_lower_bound(tmp_path):
    root = new_case(tmp_path)
    nomid = write_csv(root / "evidence" / "a.csv", [[str(T0 + i), "processed", f"u{i}@d.example"] for i in range(3)],
                      header=["processed", "event", "email"])
    withmid = write_csv(root / "evidence" / "b.csv", [row(T0 + 10 + i, i) for i in range(2)])
    assert intake(root, nomid) == 1 and intake(root, withmid) in OK
    assert intake(root, stats_file(root, "s.json", [(DAY, 5)]), source="sendgrid-stats-json") in OK
    data = report(root)
    r = data["reconciliation"]["rows"][0]
    assert r["activity_count_is"] == "lower bound" and "evidence 1 (no message_id column)" in r["comparison"]
    assert any("at least 2 (40.0%)" in h for h in data["headline"])
    assert "Note: message_id is missing from evidence 1" in md_text(root)


def test_an_export_without_an_event_column_is_not_a_missing_slice(tmp_path):
    root = new_case(tmp_path)
    a = write_csv(root / "evidence" / "a.csv", [row(T0 + 60 * i, i) for i in range(10)])
    b = write_csv(root / "evidence" / "b.csv", [[str(T0 + 600 + 60 * i), f"n{i}.x", "processed", f"v{i}@d.example",
                                                 "203.0.113.1"] for i in range(10)],
                  header=["processed", "message_id", "status", "email", "originating_ip"])
    assert intake(root, a, requested_start=W0, requested_end="2025-10-07T00:10:00Z", filter="k") in OK
    assert intake(root, b, requested_start="2025-10-07T00:10:00Z", requested_end="2025-10-07T00:20:00Z",
                  filter="k") == 1
    assert intake(root, stats_file(root, "s.json", [(DAY, 20)]), source="sendgrid-stats-json") in OK
    data = report(root)
    cf = data["cross_file"]
    assert cf["combined_empty_minute_ranges"] == []
    assert cf["not_evaluable_exports"] == [{"evidence_id": 2, "reason": "no event column",
                                            "from_utc": "2025-10-07T00:10:00Z", "to_utc": "2025-10-07T00:20:00Z",
                                            "bounded_by": "requested window"}]
    r = data["reconciliation"]["rows"][0]
    assert r["activity_count_is"] == "lower bound" and "evidence 2 (no event column)" in r["comparison"]
    assert any("at least 10 (50.0%)" in h for h in data["headline"])
    assert not any("Across all exports" in h for h in data["headline"])


# ----- absent columns are n/a, never zero -------------------------------------------------------------------------

def test_absent_event_column_gives_na_not_zero_in_tables_json_and_csv(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "s.csv", [[str(T0 + i), f"m{i}.x", "processed", f"u{i}@d.example",
                                                 "203.0.113.1"] for i in range(3)],
                  header=["processed", "message_id", "status", "email", "originating_ip"])
    assert intake(root, f) == 1
    data = report(root)
    s = data["summary"]
    assert s["hourly"][0]["processed"] is None and s["hourly"][0]["records"] == 3
    assert s["inventories"]["originating_ips"]["top"][0]["processed"] is None
    assert s["inventories"]["recipient_domains"]["top"][0]["delivered"] is None
    assert s["totals"]["processed_records"] is None
    res = results(root)
    for name in ("hourly.csv", "originating_ips.csv", "recipient_domains.csv", "minute_series.csv"):
        rows = read_csv(res / name)
        col = next(i for i, h in enumerate(rows[0]) if h.startswith("processed"))
        assert rows[0][col] == "processed (n/a: no event column in the exports)"
        assert all(r[col] == "" for r in rows[1:])
    md = md_text(root)
    # the export (no requested window) covers only 00:00:00 to 00:00:02 of that hour, so its count is a lower bound
    assert "| 2025-10-07T00:00:00Z | ≥ 3 | n/a | n/a |" in md
    assert "| `203[.]0[.]113[.]1` |" not in md and "| n/a | 3 | 3 | 3 | n/a |" in md


# ----- senders ------------------------------------------------------------------------------------------------------

def test_a_sender_that_is_also_a_recipient_is_masked_and_its_own_copy_withheld(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + i, i, email=f"user{i}@victims.example") for i in range(20)]
    rows.append(row(T0 + 30, 30, email="billing@brand.example"))      # one copy to the sender's own address
    assert intake(root, write_csv(root / "evidence" / "a.csv", rows)) in OK
    senders = {r["from_addr"]: r for r in report(root)["summary"]["inventories"]["senders"]["top"]}
    # billing@brand.example is a recipient address in the case: the domain stays visible, the local part does not.
    assert senders["<recipient address>@brand.example"]["processed"] == 20
    assert senders["<recipient address>@brand.example"]["addresses"] == 1
    assert senders["<recipient address>@brand.example"]["display_name"] is None
    assert senders[sg_analyze.WITHHELD]["records"] == 1
    assert "billing@brand.example" not in md_text(root)


def test_display_names_and_encoded_addresses_neither_leak_nor_fragment_senders(tmp_path):
    root = new_case(tmp_path)
    rows = []
    for i in range(6):
        r = row(T0 + i, i, email=f"victim{i}@corp.example", subject="Ref user%40corp.example reset")
        r[7] = f'"victim{i}@corp.example" <alerts@brand.example>'
        rows.append(r)
    r = row(T0 + 10, 10, email="self@corp.example")
    r[7] = "self%40corp.example (Mailbox Admin)"
    rows.append(r)
    r = row(T0 + 11, 11, email="wide@corp.example")
    r[7] = "Wide Admin <wide＠corp.example>"
    rows.append(r)
    assert intake(root, write_csv(root / "evidence" / "a.csv", rows)) in OK
    senders = report(root)["summary"]["inventories"]["senders"]
    by = {r["from_addr"]: r for r in senders["top"]}
    assert senders["total"] == 2
    assert by["alerts@brand.example"]["records"] == 6 and by["alerts@brand.example"]["display_name"] == "<email>"
    assert by[sg_analyze.WITHHELD]["records"] == 2 and by[sg_analyze.WITHHELD]["display_name"] is None
    text = all_output_text(root)
    for leaked in ["victim0@corp", "victim5@corp", "self%40corp", "self@corp", "wide＠corp", "user%40corp",
                   "Mailbox Admin", "Wide Admin"]:
        assert leaked not in text, leaked


# ----- exit code ------------------------------------------------------------------------------------------------------

def test_report_exits_1_on_a_coverage_problem_and_0_when_clean(tmp_path, monkeypatch, capsys):
    clean_case = new_case(tmp_path, "clean")
    a = [row(T0 + 60 * i, i, key="KEY1") for i in range(40)]
    b = [row(T0 + 60 * i, i, key="KEY1") for i in range(30, 60)]       # overlaps a: an info note, not a problem
    assert intake(clean_case, write_csv(clean_case / "evidence" / "a.csv", a), requested_start=W0,
                  requested_end="2025-10-07T00:40:00Z", filter="k") in OK
    assert intake(clean_case, write_csv(clean_case / "evidence" / "b.csv", b), requested_start="2025-10-07T00:30:00Z",
                  requested_end=W1, filter="k") in OK
    capsys.readouterr()
    assert main(["sendgrid", "report", str(clean_case)]) == 0
    err = capsys.readouterr().err
    assert "NOTE: 10 record(s) appear in more than one export" in err and "WARNING" not in err

    monkeypatch.setattr(sg_analyze, "ACTIVITY_CSV_CAP", 40)
    capped = new_case(tmp_path, "capped")
    assert intake(capped, write_csv(capped / "evidence" / "a.csv", a), requested_start=W0, requested_end=W1,
                  filter="k") in OK
    capsys.readouterr()
    assert main(["sendgrid", "report", str(capped)]) == 1
    assert "WARNING: Evidence 1: The record count equals" in capsys.readouterr().err


# ----- statistics files ----------------------------------------------------------------------------------------------

def test_repeated_values_inside_one_stats_file_are_not_summed(tmp_path):
    root = new_case(tmp_path)
    assert intake(root, write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(5)])) in OK
    st = stats_file(root, "s.json", [(DAY, 600_000), (DAY, 14_000_000)])   # e.g. two pulls concatenated
    assert intake(root, st, source="sendgrid-stats-json") in OK
    rec = report(root)["reconciliation"]
    assert rec["rows"][0]["stats_processed"] == 14_000_000
    assert [v["value"] for v in rec["conflicts"][0]["values"]] == [600_000, 14_000_000]
    assert any("never added together" in n for n in rec["notes"])


def test_weekly_stats_are_described_as_not_compared(tmp_path):
    root = new_case(tmp_path)
    assert intake(root, write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(5)])) in OK
    st = stats_file(root, "w.json", [("2025-10-06", 14_000_000)])
    assert intake(root, st, source="sendgrid-stats-json", aggregated_by="week") in OK
    rec = report(root)["reconciliation"]
    assert rec["rows"] == []
    assert any("holds weekly or monthly buckets" in n for n in rec["notes"])
    assert any("No statistics file with daily values" in n for n in rec["notes"])
    assert not any("holds no daily values" in n for n in rec["notes"])


# ----- outputs are never overwritten --------------------------------------------------------------------------------

def test_two_reports_in_the_same_second_do_not_overwrite_each_other(tmp_path, monkeypatch):
    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 10, 9, 12, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(cli, "datetime", Frozen)
    root = new_case(tmp_path)
    assert intake(root, write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(5)])) in OK
    assert main(["sendgrid", "report", str(root), "--top", "1"]) in OK
    first = (root / "reports" / "sendgrid-triage-20261009T120000Z.md").read_bytes()
    assert main(["sendgrid", "report", str(root), "--top", "2"]) in OK
    assert (root / "reports" / "sendgrid-triage-20261009T120000Z.md").read_bytes() == first
    assert (root / "reports" / "sendgrid-triage-20261009T120000Z_02.md").exists()
    assert (root / "analysis" / "valkyrie" / "results" / "sendgrid-20261009T120000Z_02" / "hourly.csv").exists()
    assert sorted((root / "reports").glob("*.md"))[-1].name.endswith("_02.md")   # the later run sorts last
    assert main(["verify", str(root)]) == 0


# ----- text hygiene and link domains --------------------------------------------------------------------------------

def test_separators_and_invisible_characters_never_reach_the_outputs(tmp_path):
    bad = ["\u2028", "\u2029", "\u0085", "\u009b", "\u00ad", "\u061c", "\u202e", "\u200b"]
    assert all(ch not in clean("a" + ch + "b") for ch in bad)
    root = new_case(tmp_path)
    subj = "line" + "".join(bad) + "end"
    assert intake(root, write_csv(root / "evidence" / "a.csv", [row(T0, 1, subject=subj)])) in OK
    report(root)
    md = md_text(root)
    assert all(ch not in md for ch in bad)
    subjects = (results(root) / "subjects.csv").read_text(encoding="utf-8")
    assert all(ch not in subjects for ch in bad)


def test_link_domains_are_idna_normalized_and_homoglyphs_flagged(tmp_path):
    root = new_case(tmp_path)
    urls = ["https://www.аpple.com/login", "https://www.apple.com/", "https://evil.example/a",
            "https://ｅｖｉｌ．ｅｘａｍｐｌｅ/b",
            "https://evil。example/c", "https://EVIL.example/d"]
    rows = [row(T0 + i, i, event="click", url=u) for i, u in enumerate(urls)]
    assert intake(root, write_csv(root / "evidence" / "a.csv", rows)) in OK
    top = {r["url_domain"]: r for r in report(root)["summary"]["inventories"]["link_domains"]["top"]}
    assert set(top) == {"www.xn--pple-43d.com", "www.apple.com", "evil.example"}
    assert top["evil.example"]["clicks"] == 4 and top["evil.example"]["raw_forms"] == 3
    homo = top["www.xn--pple-43d.com"]
    assert homo["url_domain_unicode"] == "www.аpple.com"
    assert "IDN" in homo["idn_flags"] and "CYRILLIC+LATIN" in homo["idn_flags"]
    md = md_text(root)
    assert "`www[.]xn--pple-43d[.]com` | `www[.]аpple[.]com`" in md and "．" not in md


# ----- recipients without a domain ----------------------------------------------------------------------------------

def test_recipients_without_a_domain_are_counted(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0, 1, email="a@d.example"), row(T0 + 1, 2, email="no-at-sign"),
            row(T0 + 2, 3, email="Display Name <x@corp.example>")]
    assert intake(root, write_csv(root / "evidence" / "a.csv", rows)) in OK
    data = report(root)
    inv = data["summary"]["inventories"]["recipient_domains"]
    assert sum(r["recipients"] for r in inv["top"]) == data["summary"]["totals"]["recipients"] == 3
    assert {r["domain"]: r["recipients"] for r in inv["top"]}["(no domain)"] == 2
    assert data["summary"]["totals"]["recipients_without_domain"] == 2
    assert "x@corp.example" not in all_output_text(root)


# ----- rejected-record numbering -------------------------------------------------------------------------------------

def test_rejected_record_numbers_are_described_as_the_store_holds_them(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "bad.csv", [row(T0, 1), row(T0 + 1, 2)])
    with open(f, "a", encoding="utf-8") as fh:
        fh.write("garbage,with,far,too,many,columns,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n")
    assert intake(root, f) in OK
    data = report(root)
    entry = data["evidence"][0]
    text = data["coverage"][0]["reject_line_numbering"]
    # the intake says what the stored number is; an intake that does not say stored the CSV reader's count
    assert text == (entry.get("reject_line_numbers") or sg_analyze.REJECT_LINES_PARSER)
    assert f"Rejected records, by {text}" in md_text(root)
    assert sg_analyze.reject_line_numbering({"reject_line_numbers": "physical lines (header = line 1)"}) == \
        "physical lines (header = line 1)"


# ----- duplicates across exports with different layouts -------------------------------------------------------------

def test_duplicates_across_different_layouts_are_removed_on_canonical_fields(tmp_path):
    root = new_case(tmp_path)
    a = [row(T0 + 60 * i, i) for i in range(12)]
    order = list(reversed(HEADER))
    b = []
    for i in range(8, 20):                                            # 8..11 overlap with a
        r = dict(zip(HEADER, row(T0 + 60 * i, i)))
        r["processed"] = str((T0 + 60 * i) * 1000)                    # milliseconds instead of seconds
        b.append([r[h] for h in order])
    assert intake(root, write_csv(root / "evidence" / "a.csv", a)) in OK
    assert intake(root, write_csv(root / "evidence" / "b.csv", b, header=[h.upper() for h in order])) in OK
    data = report(root)
    cf = data["cross_file"]
    assert cf["dedup"]["basis"] == "canonical"
    # b's millisecond timestamps are finer than a's seconds, so b's copy is the one kept for citation
    assert cf["exact_duplicates_removed"] == [{"evidence_id": 1, "duplicate_of_evidence_id": 2, "records": 4}]
    assert cf["same_event_in_several_files_after_dedup"] == 0
    assert data["summary"]["totals"]["processed_records"] == 20
    assert data["summary"]["inventories"]["originating_ips"]["top"][0]["processed"] == 20


def test_an_export_without_message_id_is_matched_on_event_recipient_and_second(tmp_path):
    root = new_case(tmp_path)
    a = write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(3)])
    b = write_csv(root / "evidence" / "b.csv", [[str(T0 + i), "processed", f"user{i}@dom{i % 3}.example"]
                                                for i in range(3)], header=["processed", "event", "email"])
    assert intake(root, a) in OK and intake(root, b) == 1
    data = report(root)
    cf = data["cross_file"]
    assert cf["dedup"]["basis"] == "canonical" and "has no message_id column" in cf["dedup"]["note"]
    assert cf["exact_duplicates_removed"] == [{"evidence_id": 2, "duplicate_of_evidence_id": 1, "records": 3}]
    assert cf["unmatched_copies"] == [] and cf["possible_double_count"] == 0
    assert data["summary"]["totals"]["records"] == 3


def test_an_export_without_event_or_recipient_column_is_flagged_where_it_overlaps(tmp_path):
    root = new_case(tmp_path)
    a = write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(5)])
    b = write_csv(root / "evidence" / "b.csv", [[str(T0 + i), f"m{i:06d}.f.0", f"user{i}@dom{i % 3}.example"]
                                                for i in range(2, 8)], header=["processed", "message_id", "email"])
    assert intake(root, a) in OK and intake(root, b) == 1
    data = report(root)
    cf = data["cross_file"]
    assert cf["dedup"]["basis"] == "verbatim" and "event" in cf["dedup"]["note"]
    assert cf["exact_duplicates_removed"] == []
    # b's records from 00:00:02 to 00:00:04, where a holds records too, cannot be compared with a's: up to 3 twice
    u = cf["unmatched_copies"]
    assert [(x["kind"], x["evidence_ids"], x["upper_bound"]) for x in u] == [("not comparable", [1, 2], 3)]
    assert cf["possible_double_count"] == 3
    text = [h for h in data["headline"] if "matched only when identical" in h]
    assert len(text) == 2 and all("too high by up to 3" in h for h in text)


# ----- export cap with accepted unaccounted lines --------------------------------------------------------------------

def test_cap_counts_unaccounted_lines_as_possible_records(tmp_path, monkeypatch):
    root = new_case(tmp_path)
    f = root / "evidence" / "q.csv"
    rows = [row(T0 + 60 * i, i) for i in range(20)]
    rows[5][6] = 'broken "quote'
    write_csv(f, rows)
    f.write_text(f.read_text().replace('"broken ""quote"', '"broken quote'))
    assert intake(root, f, accept_unaccounted_lines=True, requested_start=W0, requested_end=W1) == 1
    e = __import__("valkyrie_ir.case", fromlist=["Case"]).Case.open(root).evidence[0]
    monkeypatch.setattr(sg_analyze, "ACTIVITY_CSV_CAP", e["records_parsed"] + e["records_rejected"]
                        + e["lines_unaccounted"])
    cov = report(root)["coverage"][0]
    assert cov["cap"] == "possible"
    assert any("possibly truncated" in x for x in cov["findings"])
    assert "export cap possibly reached" in md_text(root)
