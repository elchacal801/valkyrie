"""Tests for coverage, de-duplication and column mapping in the SendGrid report.

Every input here is a small SYNTHETIC CSV, zip or Stats API JSON built inline; none is a capture of real SendGrid
output.
"""

import csv
import json
import zipfile

import pytest

duckdb = pytest.importorskip("duckdb")

from tests.test_valkyrie_ir_sendgrid import (  # noqa: E402
    HEADER, OK, T0, intake, md_text, new_case, report, row, write_csv)
from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import analyze as sg_analyze  # noqa: E402
from valkyrie_ir.sendgrid.schema import map_columns  # noqa: E402

W0, W1 = "2025-10-07T00:00:00Z", "2025-10-07T01:00:00Z"


def results(root):
    return sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.reader(f))


# ----- recipient column names ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["Recipient Email", "recipient email", "RECIPIENT_EMAIL", "email_address",
                                  "Email Address", "to_address", "To Address", "recipient_address", "to",
                                  "recipient", "Recipient"])
def test_recipient_column_aliases_map_to_email(name):
    mapping, notes, _ = map_columns(["processed", "event", name], {})
    assert mapping["email"] == (name, 2)
    assert notes[name] == "mapped to email"


def test_an_export_with_a_recipient_email_header_is_mapped_at_intake(tmp_path):
    root = new_case(tmp_path)
    header = [("Recipient Email" if h == "email" else h) for h in HEADER]
    f = write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(3)], header=header)
    assert intake(root, f, requested_start=W0, requested_end=W1, filter="k") in OK
    e = json.loads((root / "case.json").read_text())["evidence"][0]
    assert e["column_map"]["email"] == "Recipient Email"
    assert "email" not in e["key_fields_not_in_export"]


# ----- api_key_id present but empty ---------------------------------------------------------------------------------

def test_api_keys_per_ip_read_empty_not_zero_when_the_column_is_empty(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0 + 60 * i, i) for i in range(5)])   # api_key_id always ''
    assert intake(root, f, requested_start=W0, requested_end=W1, filter="key demo") in OK
    data = report(root)
    ip = data["summary"]["inventories"]["originating_ips"]
    assert ip["top"][0]["api_keys"] is None
    assert ip["top"][0]["api_key_id_values"] == "empty in every record"
    assert ip["empty_columns"] == {"api_keys": "api_key_id is empty in every record"}
    hdr = read_csv(results(root) / "originating_ips.csv")[0]
    assert "api_keys (empty: api_key_id is empty in every record)" in hdr
    rows = read_csv(results(root) / "originating_ips.csv")[1:]
    assert rows[0][hdr.index("api_keys (empty: api_key_id is empty in every record)")] == ""
    md = md_text(root)
    line = next(x for x in md.splitlines() if x.startswith("| `203.0.113.9`"))
    assert line.split("|")[7].strip() == "empty"
    assert "API key IDs seen in the rows: none. The api_key_id column exists but is empty in every record" in md


def test_api_keys_per_ip_are_counted_when_recorded_and_na_without_the_column(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0 + 60 * i, i, key="SG.k1") for i in range(3)])
    assert intake(root, f, requested_start=W0, requested_end=W1, filter="k") in OK
    ip = report(root)["summary"]["inventories"]["originating_ips"]
    assert ip["top"][0]["api_keys"] == 1 and ip["top"][0]["api_key_id_values"] == "recorded"
    assert "empty_columns" not in ip

    root2 = new_case(tmp_path, "c2")
    hdr = [h for h in HEADER if h != "api_key_id"]
    rows = [[v for h, v in zip(HEADER, row(T0 + 60 * i, i)) if h != "api_key_id"] for i in range(3)]
    f2 = write_csv(root2 / "evidence" / "b.csv", rows, header=hdr)
    assert intake(root2, f2, requested_start=W0, requested_end=W1, filter="k") in OK
    data = report(root2)
    ip = data["summary"]["inventories"]["originating_ips"]
    assert ip["top"][0]["api_keys"] is None and ip["top"][0]["api_key_id_values"] == "not in this export"
    assert ip["not_evaluable_columns"]["api_keys"] == "no api_key_id column in the exports"
    line = next(x for x in md_text(root2).splitlines() if x.startswith("| `203.0.113.9`"))
    assert line.split("|")[7].strip() == "n/a"


# ----- report text --------------------------------------------------------------------------------------------------

def test_organizations_table_names_its_count_domains_and_the_method_names_the_400_day_rule(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + i, i, email=f"user{i}@northgate.example") for i in range(3)]
    f = write_csv(root / "evidence" / "a.csv", rows)
    assert intake(root, f, requested_start=W0, requested_end=W1, filter="k") in OK
    data = report(root)
    md = md_text(root)
    org = data["targeting"]["organizations"]["top"][0]
    assert org["org_domain"] == "northgate.example" and org["domains"] == 1
    assert "| Domain | Type | Domains | Recipients |" in md
    assert "Subdomains |" not in md
    assert "middle 99%" not in md
    assert "the stretch of at most 400 days holding the most records" in md


# ----- duplicates across exports when one export fills a field the other leaves empty ------------------------------

def _support_rows(rows, key="AbCdEfGhIjKlMnOpQrStUv"):
    """SYNTHETIC support-export copies of console rows: api_key_id filled, an extra sg_event_id column."""
    out = []
    for r in rows:
        r = list(r)
        r[HEADER.index("api_key_id")] = key
        out.append(r + [f"evt-{r[1]}-{r[2]}"])
    return out


def test_a_field_one_export_leaves_empty_does_not_stop_duplicates_matching(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + 30 * i, i) for i in range(30)]
    a = write_csv(root / "evidence" / "console.csv", rows[:20])
    b = write_csv(root / "evidence" / "support.csv", _support_rows(rows[10:]), header=HEADER + ["sg_event_id"])
    assert intake(root, a, requested_start=W0, requested_end=W1, filter="k") in OK
    assert intake(root, b, requested_start=W0, requested_end=W1, filter="k") in OK
    data = report(root)
    cf = data["cross_file"]
    assert cf["dedup"]["basis"] == "canonical"
    # the support copy fills more fields, so it is the copy kept for citation
    assert cf["exact_duplicates_removed"] == [{"evidence_id": 1, "duplicate_of_evidence_id": 2, "records": 10}]
    assert cf["same_event_in_several_files_after_dedup"] == 0
    t = data["summary"]["totals"]
    assert t["records"] == 30 and t["processed_records"] == 30 and t["messages"] == 30
    assert data["summary"]["inventories"]["originating_ips"]["top"][0]["processed"] == 30
    # the key ID the support export fills is on every record it holds, whichever copy is kept
    keys = data["summary"]["inventories"]["api_keys"]["top"]
    assert [(k["api_key_id"], k["processed"], k["records"]) for k in keys] == [("AbCdEfGhIjKlMnOpQrStUv", 20, 20)]
    assert "where both copies fill them" in md_text(root)


def test_the_same_layout_with_a_field_filled_in_one_export_is_matched_too(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + 30 * i, i) for i in range(30)]
    a = write_csv(root / "evidence" / "a.csv", rows[:20])
    k = HEADER.index("api_key_id")
    b = write_csv(root / "evidence" / "b.csv", [r[:k] + ["SG.key"] + r[k + 1:] for r in rows[10:]])
    assert intake(root, a, requested_start=W0, requested_end=W1, filter="k") in OK
    assert intake(root, b, requested_start=W0, requested_end=W1, filter="k") in OK
    data = report(root)
    assert data["cross_file"]["exact_duplicates_removed"][0]["records"] == 10
    assert data["summary"]["totals"]["records"] == 30
    # the analyzed record takes the key ID from the copy that fills it: all 20 records b holds carry it
    keys = data["summary"]["inventories"]["api_keys"]["top"]
    assert keys[0]["api_key_id"] == "SG.key" and keys[0]["records"] == 20


def test_conflicting_values_keep_both_copies_and_say_counts_can_be_too_high(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + 30 * i, i) for i in range(4)]
    a = write_csv(root / "evidence" / "a.csv", rows)
    other = [list(r) for r in rows[2:]]
    other[0][HEADER.index("originating_ip")] = "198.51.100.7"      # a different value in a field both fill
    b = write_csv(root / "evidence" / "b.csv", _support_rows(other), header=HEADER + ["sg_event_id"])
    assert intake(root, a, requested_start=W0, requested_end=W1, filter="k") in OK
    assert intake(root, b, requested_start=W0, requested_end=W1, filter="k") in OK
    data = report(root)
    cf = data["cross_file"]
    assert cf["exact_duplicates_removed"][0]["records"] == 1
    assert cf["same_event_in_several_files_after_dedup"] == 2
    assert data["summary"]["totals"]["records"] == 5
    item = next(h for h in data["headline"] if "were not matched as duplicates" in h)
    assert "the copies hold different filled values in a field" in item and "too high" in item


def _capped_case(tmp_path, monkeypatch, stats=True):
    """Export A: 20 sends from 00:00 to 00:19, at a (patched) cap of 20, asked for the whole of 2025-10-07; Stats
    API values for 2025-10-06, -07 and -08 (SYNTHETIC)."""
    from valkyrie_ir.sendgrid import analyze as sg_analyze
    monkeypatch.setattr(sg_analyze, "ACTIVITY_CSV_CAP", 20)
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0 + 60 * i, i) for i in range(20)])
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-08T00:00:00Z",
                  filter="k") in OK
    if stats:
        s = root / "evidence" / "stats.json"
        s.write_text(json.dumps([{"date": d, "stats": [{"metrics": {"processed": n}}]}
                                 for d, n in (("2025-10-06", 5), ("2025-10-07", 100), ("2025-10-08", 7))]))
        assert intake(root, s, source="sendgrid-stats-json", aggregated_by="day") in OK
    return root


def test_series_show_na_not_zero_after_a_capped_exports_last_record(tmp_path, monkeypatch):
    root = _capped_case(tmp_path, monkeypatch)
    data = report(root)
    cov = data["coverage"][0]
    assert cov["cap"] == "equal" and cov["edges"]["missing"] == "end"
    iv = data["cross_file"]["covered_intervals"]
    # the covered time ends at the last record, that instant excluded: the cap can cut records off there
    assert iv == [{"evidence_id": 1, "from_utc": "2025-10-07T00:00:00Z", "to_utc": "2025-10-07T00:19:00Z",
                   "complete": True, "bounded_by": "requested window up to the last record (that instant excluded)"}]
    hourly = data["summary"]["hourly"]
    assert len(hourly) == 24
    assert hourly[0]["coverage"] == "partly" and hourly[0]["records"] == 20 and hourly[0]["processed"] == 20
    for h in hourly[1:]:
        assert h["coverage"] == "not covered"
        assert h["records"] is None and h["processed"] is None and h["delivered"] is None
    ser = data["summary"]["series"]
    assert ser["hours_not_covered"] == 23 and ser["hours_partly_covered"] == 1
    res = results(root)
    hours = read_csv(res / "hourly.csv")
    hdr = hours[0]
    assert hdr[-1] == "coverage"
    later = [dict(zip(hdr, r)) for r in hours[2:]]
    assert all(r["records"] == "" and r["processed"] == "" and r["coverage"] == "not covered" for r in later)
    minutes = {r[0]: dict(zip(read_csv(res / "minute_series.csv")[0], r))
               for r in read_csv(res / "minute_series.csv")[1:]}
    assert minutes["2025-10-07T00:18:00Z"]["coverage"] == "covered"
    assert minutes["2025-10-07T00:19:00Z"]["coverage"] == "not covered, has records"
    assert minutes["2025-10-07T00:20:00Z"]["coverage"] == "not covered"
    assert minutes["2025-10-07T00:20:00Z"]["processed"] == "" and minutes["2025-10-07T00:20:00Z"]["records"] == ""
    days = read_csv(res / "daily.csv")
    day = dict(zip(days[0], days[1]))
    assert day["coverage"] == "partly" and day["records"] == "20"
    md = md_text(root)
    assert "| 2025-10-07T00:00:00Z | ≥ 20 | ≥ 20 |" in md
    assert "| 2025-10-07T05:00:00Z | n/a | n/a | n/a | n/a | n/a | n/a | not covered |" in md
    assert "23 of the 24 hours lie in time no export covers and 1 partly." in md


def _ms(t):
    return str(round(t * 1000))


def test_a_capped_exports_covered_time_ends_at_its_last_record(tmp_path, monkeypatch):
    """A capped export whose last send is at 00:00:59.200 (last record, its delivery, at 59.204): the minute 00:00 is
    not wholly covered, because records of 59.204 to 00:01:00 can be beyond the cap."""
    monkeypatch.setattr(sg_analyze, "ACTIVITY_CSV_CAP", 20)
    root = new_case(tmp_path)
    sends = [T0 + 6.5 * i + 0.7 for i in range(9)] + [T0 + 59.2]
    rows = [r for i, t in enumerate(sends) for r in (row(_ms(t), i), row(_ms(t + 0.004), i, event="delivered"))]
    f = write_csv(root / "evidence" / "a.csv", rows)
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-08T00:00:00Z",
                  filter="k") in OK
    s = root / "evidence" / "stats.json"
    s.write_text(json.dumps([{"date": "2025-10-07", "stats": [{"metrics": {"processed": 100}}]}]))
    assert intake(root, s, source="sendgrid-stats-json", aggregated_by="day") in OK
    data = report(root)
    assert data["coverage"][0]["edges"]["missing"] == "end"
    iv = data["cross_file"]["covered_intervals"]
    assert [(i["from_utc"], i["to_utc"], i["complete"]) for i in iv] == [
        ("2025-10-07T00:00:00Z", "2025-10-07T00:00:59.204000Z", True)]
    minutes = {r[0]: dict(zip(read_csv(results(root) / "minute_series.csv")[0], r))
               for r in read_csv(results(root) / "minute_series.csv")[1:]}
    assert minutes["2025-10-07T00:00:00Z"]["coverage"] == "partly"
    r = data["reconciliation"]["rows"][0]
    assert r["activity_processed_messages"] == 10 and r["activity_count_is"] == "exact"


def test_a_capped_export_missing_its_start_covers_from_just_after_its_first_record(tmp_path, monkeypatch):
    monkeypatch.setattr(sg_analyze, "ACTIVITY_CSV_CAP", 20)
    root = new_case(tmp_path)
    rows = [row(_ms(T0 + 3000.5 + 29.9 * i), i) for i in range(20)]       # 00:50:00.500 to 00:59:28.600
    f = write_csv(root / "evidence" / "a.csv", rows)
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T01:00:00Z",
                  filter="k") in OK
    data = report(root)
    assert data["coverage"][0]["edges"]["missing"] == "start"
    iv = data["cross_file"]["covered_intervals"]
    assert [(i["from_utc"], i["to_utc"]) for i in iv] == [("2025-10-07T00:50:00.501000Z", "2025-10-07T01:00:00Z")]


def test_a_covered_period_without_records_still_shows_zero(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [row(T0 + 60 * i, i) for i in range(5)])
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T03:00:00Z",
                  filter="k") in OK
    data = report(root)
    hourly = data["summary"]["hourly"]
    assert [h["coverage"] for h in hourly] == ["covered"] * 3
    assert hourly[1]["records"] == 0 and hourly[1]["processed"] == 0
    assert "| 2025-10-07T01:00:00Z | 0 | 0 | 0 | 0 | 0 | 0 | covered |" in md_text(root)


def test_records_trailing_the_window_do_not_make_their_time_covered(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + 60 * i, i) for i in range(10)] + [row(T0 + 60 * 11 + 5, 9, event="delivered")]
    f = write_csv(root / "evidence" / "a.csv", rows)
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T00:10:00Z",
                  filter="k") in OK
    data = report(root)
    iv = data["cross_file"]["covered_intervals"]
    assert [(i["from_utc"], i["to_utc"], i["complete"]) for i in iv] == [
        ("2025-10-07T00:00:00Z", "2025-10-07T00:10:00Z", True)]
    minutes = {r[0]: dict(zip(read_csv(results(root) / "minute_series.csv")[0], r))
               for r in read_csv(results(root) / "minute_series.csv")[1:]}
    assert minutes["2025-10-07T00:09:00Z"]["coverage"] == "covered"
    assert minutes["2025-10-07T00:10:00Z"]["coverage"] == "not covered"
    assert minutes["2025-10-07T00:10:00Z"]["processed"] == "" and minutes["2025-10-07T00:10:00Z"]["records"] == ""
    m11 = minutes["2025-10-07T00:11:00Z"]
    assert m11["coverage"] == "not covered, has records"
    assert m11["records"] == "1" and m11["delivered"] == "1"      # lower bounds
    assert m11["processed"] == "" and m11["dropped"] == ""         # 0 in time no export covers: n/a, never 0
    assert data["summary"]["series"]["hours_not_covered_with_records"] == 0
    assert data["summary"]["hourly"][0]["coverage"] == "partly"


def _late_opens_case(tmp_path, stray=None):
    """A 32-minute window on 2025-10-07 with sends, plus opens 1 and 2 days later (normal for opens), or one stray
    open far before the window; Stats for 10-07 to 10-10. SYNTHETIC."""
    root = new_case(tmp_path)
    rows = [row(T0 + 13 * 3600 + 58 * 60 + 20 * i, i) for i in range(60)]
    if stray is None:
        rows += [row(T0 + 86400 * (1 + i % 2) + 3600 + i, i, event="open") for i in range(40)]
    else:
        rows += [row(stray, 1, event="open")]
    f = write_csv(root / "evidence" / "a.csv", rows)
    assert intake(root, f, requested_start="2025-10-07T13:58:00Z", requested_end="2025-10-07T14:30:00Z",
                  filter="k") in OK
    s = root / "evidence" / "stats.json"
    days = ("2025-10-05", "2025-10-06", "2025-10-07", "2025-10-08", "2025-10-09", "2025-10-10")
    s.write_text(json.dumps([{"date": d, "stats": [{"metrics": {"processed": 52000}}]} for d in days]))
    assert intake(root, s, source="sendgrid-stats-json", aggregated_by="day") in OK
    return root


def test_late_opens_on_later_days_do_not_make_those_days_covered(tmp_path):
    root = _late_opens_case(tmp_path)
    data = report(root)
    assert [(i["from_utc"], i["to_utc"]) for i in data["cross_file"]["covered_intervals"]] == [
        ("2025-10-07T13:58:00Z", "2025-10-07T14:30:00Z")]
    rows = {r["day"]: r for r in data["reconciliation"]["rows"]}
    r = rows["2025-10-07"]
    assert r["activity_minutes_covered"] == 32 and r["activity_processed_messages"] == 60
    for d in ("2025-10-08", "2025-10-09", "2025-10-10"):
        r = rows[d]
        assert r["activity_count_is"] == "not covered" and r["activity_processed_messages"] is None
        assert r["activity_minutes_covered"] == 0 and r.get("processed_delta") is None
    assert "the exports hold 20 record(s) on this day, none of them a send" in rows["2025-10-08"]["comparison"]
    assert "record(s) on this day" not in rows["2025-10-10"]["comparison"]
    head = data["headline"]
    assert not any("hold 0 (0.0%)" in h for h in head)
    assert ("SendGrid statistics: 52,000 messages processed on 2025-10-08; no activity export covers this day, so "
            "the exports hold no record of them (§10).") in head
    assert any(h.startswith("SendGrid statistics: 52,000 messages processed on 2025-10-07; the exports hold 60 (0.1%), "
                            "and cover only 32 of its 1,440 minutes") for h in head)
    days = {d["day"]: d for d in data["summary"]["daily"]}
    assert days["2025-10-08"]["coverage"] == "not covered, has records"
    assert days["2025-10-08"]["records"] == 20 and days["2025-10-08"]["processed"] is None
    hours = {h["hour"]: h for h in data["summary"]["hourly"]}
    h = hours["2025-10-08T01:00:00Z"]
    assert h["coverage"] == "not covered, has records" and h["processed"] is None and h["records"] == 20
    assert hours["2025-10-08T02:00:00Z"]["coverage"] == "not covered" and hours["2025-10-08T02:00:00Z"]["records"] is None
    assert hours["2025-10-07T14:00:00Z"]["coverage"] == "partly"
    csv_rows = read_csv(results(root) / "stats_reconciliation.csv")
    hdr = csv_rows[0]
    r08 = next(x for x in csv_rows[1:] if x[0] == "2025-10-08")
    assert r08[hdr.index("activity_count_is")] == "not covered" and r08[hdr.index("activity_processed_messages")] == ""
    assert r08[hdr.index("activity_minutes_covered")] == "0"
    md = md_text(root)
    assert "| 2025-10-08T01:00:00Z | ≥ 20 | n/a | n/a | n/a | n/a | n/a | not covered, has records |" in md


def test_one_stray_record_long_before_the_window_covers_nothing(tmp_path):
    root = _late_opens_case(tmp_path, stray=T0 - 6 * 86400 + 9 * 3600)        # 2025-10-01T09:00:00Z
    data = report(root)
    hourly = data["summary"]["hourly"]
    cov = [h["coverage"] for h in hourly]
    assert cov.count("partly") == 2 and cov.count("not covered, has records") == 1
    assert cov.count("not covered") == len(hourly) - 3
    rows = {r["day"]: r for r in data["reconciliation"]["rows"]}
    for d in ("2025-10-05", "2025-10-06", "2025-10-08"):
        assert rows[d]["activity_count_is"] == "not covered" and rows[d]["activity_minutes_covered"] == 0


def test_sends_outside_every_window_make_the_stats_figure_a_lower_bound(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + 60 * i, i) for i in range(5)] + [row(T0 + 86400 + 60, 99)]   # one send a day after the window
    f = write_csv(root / "evidence" / "a.csv", rows)
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T01:00:00Z",
                  filter="k") in OK
    s = root / "evidence" / "stats.json"
    s.write_text(json.dumps([{"date": "2025-10-08", "stats": [{"metrics": {"processed": 10}}]}]))
    assert intake(root, s, source="sendgrid-stats-json", aggregated_by="day") in OK
    r = report(root)["reconciliation"]["rows"][0]
    assert r["activity_minutes_covered"] == 0 and r["activity_processed_messages"] == 1
    assert r["activity_count_is"] == "lower bound"
    assert "no export covers this day, yet the exports hold 1 'processed' record(s) on it" in r["comparison"]


def test_a_capped_export_with_unknown_missing_part_gives_lower_bounds(tmp_path, monkeypatch):
    monkeypatch.setattr(sg_analyze, "ACTIVITY_CSV_CAP", 20)
    root = new_case(tmp_path)
    rows = [row(T0 + 60 * i, i) for i in range(19)] + [row(T0 + 3599, 19)]        # edges match the window
    f = write_csv(root / "evidence" / "a.csv", rows)
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T01:00:00Z",
                  filter="k") in OK
    s = root / "evidence" / "stats.json"
    s.write_text(json.dumps([{"date": "2025-10-07", "stats": [{"metrics": {"processed": 100}}]}]))
    assert intake(root, s, source="sendgrid-stats-json", aggregated_by="day") in OK
    data = report(root)
    assert data["coverage"][0]["edges"]["missing"] == "unknown"
    iv = data["cross_file"]["covered_intervals"]
    assert [(i["from_utc"], i["to_utc"], i["complete"]) for i in iv] == [
        ("2025-10-07T00:00:00Z", "2025-10-07T01:00:00Z", False)]
    r = data["reconciliation"]["rows"][0]
    assert r["activity_count_is"] == "lower bound" and r["activity_processed_messages"] == 20
    assert "evidence 1 (at or near the export cap, with records missing inside the time it covers)" in r["comparison"]


def test_stats_days_no_export_covers_are_not_covered_not_zero(tmp_path, monkeypatch):
    root = _capped_case(tmp_path, monkeypatch)
    data = report(root)
    rows = {r["day"]: r for r in data["reconciliation"]["rows"]}
    for d in ("2025-10-06", "2025-10-08"):
        r = rows[d]
        assert r["activity_processed_messages"] is None and r["activity_count_is"] == "not covered"
        assert r.get("processed_delta") is None and r["activity_minutes_covered"] == 0
        assert r["comparison"].startswith("not covered: no activity export covers this UTC day")
    r = rows["2025-10-07"]
    assert r["activity_processed_messages"] == 20 and r["processed_delta"] == 80
    # the send at the export's last instant lies outside the time it covers, so the figure is a lower bound
    assert r["activity_count_is"] == "lower bound" and r["activity_minutes_covered"] == 19
    assert "1 'processed' record(s) on this day lie outside the time the exports cover" in r["comparison"]
    assert any(h == "SendGrid statistics: 5 messages processed on 2025-10-06; no activity export covers this day, "
                    "so the exports hold no record of them (§10)." for h in data["headline"])
    assert not any("the exports hold 0 (0.0%)" in h for h in data["headline"])
    csv_rows = {r[0]: r for r in read_csv(results(root) / "stats_reconciliation.csv")[1:]}
    hdr = read_csv(results(root) / "stats_reconciliation.csv")[0]
    assert csv_rows["2025-10-06"][hdr.index("activity_processed_messages")] == ""
    assert csv_rows["2025-10-06"][hdr.index("activity_count_is")] == "not covered"
    md = md_text(root)
    assert "| 2025-10-06 | `global` | 5 |  | n/a |  | not covered: no activity export covers this UTC day" in md


# ----- zip members that are not exports -----------------------------------------------------------------------------

README_LINE = "SendGrid support bulk export (SYNTHETIC) for planted-reader@private.example."


def _support_zip(root, readme_name="README.txt", readme=README_LINE + "\nNo real data.\n"):
    zp = root / "evidence" / "support.zip"
    buf = (",".join(HEADER) + "\n" + "".join(",".join(r) + "\n" for r in [row(T0 + 60 * i, i) for i in range(60)]))
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr(readme_name, readme)
        z.writestr("support.csv", buf)
    return zp


def test_a_readme_in_a_support_zip_is_not_a_csv_and_its_text_is_not_echoed(tmp_path, capsys):
    root = new_case(tmp_path)
    zp = _support_zip(root)
    assert intake(root, zp, requested_start=W0, requested_end=W1, filter="k") == 1
    err = capsys.readouterr().err
    ev = json.loads((root / "case.json").read_text())["evidence"]
    readme = next(e for e in ev if e["path"].endswith("README.txt"))
    assert readme["role"] == "member-not-parsed" and readme["reason"].startswith("not a CSV")
    assert "--acknowledge-not-parsed" in err and "--map COLUMN=ts" not in err
    data = report(root)
    texts = [err, (root / "case.json").read_text(), md_text(root)] + [p.read_text() for p in (root / "reports").glob("*")]
    for t in texts:
        assert "SendGrid support bulk export" not in t and "planted-reader" not in t
    assert data["attention"] is True
    assert main(["sendgrid", "report", str(root)]) == 1


@pytest.mark.parametrize("name,text", [
    ("README.txt", "Exported by support, ticket 12345, window 2025-10-07 UTC\n"),
    ("README", "SendGrid support export, ticket 12345\n"),
    ("notes.md", "processed,event\n"),
    ("NOTES", "no delimiter on this line\n"),
])
def test_text_members_are_not_csvs_whatever_their_first_line(tmp_path, name, text):
    root = new_case(tmp_path)
    assert intake(root, _support_zip(root, name, text), requested_start=W0, requested_end=W1, filter="k") == 1
    ev = json.loads((root / "case.json").read_text())["evidence"]
    member = next(e for e in ev if e["path"].endswith("!" + name))
    assert member["role"] == "member-not-parsed" and member["reason"].startswith("not a CSV")
    first = text.splitlines()[0]
    assert first not in (root / "case.json").read_text()


def _delimited(delim, n=30):
    return (delim.join(HEADER) + "\r\n" + "".join(delim.join(r) + "\r\n" for r in
                                                  [row(T0 + 60 * i, i) for i in range(n)]))


@pytest.mark.parametrize("name,data,delim,utf16", [
    ("activity.tsv", _delimited("\t").encode(), "\t", False),
    ("activity.csv", _delimited(";").encode(), ";", False),
    ("activity.psv", _delimited("|").encode(), "|", False),
    ("Activity export.txt", b"\xff\xfe" + _delimited("\t").encode("utf-16-le"), "\t", True),
], ids=["tsv-tab", "csv-semicolon", "psv-pipe", "txt-utf16-tab"])
def test_exports_with_another_delimiter_or_utf16_in_a_zip_are_not_called_readme_text(
        tmp_path, capsys, name, data, delim, utf16):
    """SYNTHETIC: an export saved with tabs, ';' or '|', or by Excel as "Unicode Text" (UTF-16 with tabs)."""
    root = new_case(tmp_path)
    zp = root / "evidence" / "support.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr(name, data)
        z.writestr("README.txt", README_LINE + "\n")
    assert intake(root, zp, requested_start=W0, requested_end=W1, filter="k") == 1
    err = capsys.readouterr().err
    ev = json.loads((root / "case.json").read_text())["evidence"]
    member = next(e for e in ev if e["path"].endswith("!" + name))
    assert member["role"] == "member-not-parsed"
    assert member["reason"].startswith("another delimiter"), member["reason"]
    assert "text such as a README" not in member["reason"]
    assert ("--encoding utf-16" in member["reason"]) is utf16
    assert "--delimiter" in member["reason"] and "--acknowledge-not-parsed" in err
    readme = next(e for e in ev if e["path"].endswith("!README.txt"))
    assert readme["reason"].startswith("not a CSV") and "text such as a README" in readme["reason"]
    # following the advice parses the member
    kw = {"delimiter": delim}
    if utf16:
        kw["encoding"] = "utf-16"
    assert intake(root, zp, requested_start=W0, requested_end=W1, filter="k", **kw) in OK
    ev = json.loads((root / "case.json").read_text())["evidence"]
    member = next(e for e in ev if e["path"].endswith("!" + name))
    assert member["role"] != "member-not-parsed" and member["records_parsed"] == 30


def test_utf16_without_a_byte_order_mark_is_named_not_called_binary(tmp_path):
    root = new_case(tmp_path)
    zp = root / "evidence" / "support.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("export.txt", _delimited("\t").encode("utf-16-le"))
    assert intake(root, zp, requested_start=W0, requested_end=W1, filter="k") == 1
    ev = json.loads((root / "case.json").read_text())["evidence"]
    member = next(e for e in ev if e["path"].endswith("!export.txt"))
    assert member["reason"].startswith("UTF-16 without a byte order mark") and "iconv" in member["reason"]


def test_utf16_with_the_right_delimiter_asks_for_the_encoding(tmp_path, capsys):
    root = new_case(tmp_path)
    zp = root / "evidence" / "support.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("export.txt", b"\xff\xfe" + _delimited(",").encode("utf-16-le"))
    assert intake(root, zp, requested_start=W0, requested_end=W1, filter="k") == 1
    ev = json.loads((root / "case.json").read_text())["evidence"]
    member = next(e for e in ev if e["path"].endswith("!export.txt"))
    assert "--encoding utf-16" in member["reason"] and not member["reason"].startswith("not a CSV")


def test_a_text_line_in_a_csv_named_member_is_not_echoed(tmp_path, capsys):
    """SYNTHETIC: notes.csv whose first line greets two people; its text must not reach the terminal or case.json."""
    root = new_case(tmp_path)
    zp = root / "evidence" / "support.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("notes.csv", "Hello Tina Turner, Kenji Tanaka\nSee the attached export.\n")
        z.writestr("support.csv", _delimited(","))
    assert intake(root, zp, requested_start=W0, requested_end=W1, filter="k") == 1
    out = capsys.readouterr()
    ev = json.loads((root / "case.json").read_text())["evidence"]
    member = next(e for e in ev if e["path"].endswith("!notes.csv"))
    assert member["role"] == "member-not-parsed"
    assert "no timestamp column found among its 2 column(s) (not shown" in member["reason"]
    for t in (out.out, out.err, (root / "case.json").read_text()):
        assert "Tina" not in t and "Kenji" not in t


def test_header_cells_are_listed_when_one_of_them_is_a_known_column(tmp_path, capsys):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "a.csv", [["x", "m1", "processed"]], header=["When", "message_id", "event"])
    assert intake(root, f) == 3
    assert "no timestamp column found among ['When', 'message_id', 'event']" in capsys.readouterr().err


def test_acknowledging_a_member_lets_later_reports_exit_0(tmp_path, capsys):
    root = new_case(tmp_path)
    zp = _support_zip(root)
    assert intake(root, zp, requested_start=W0, requested_end=W1, filter="k") == 1
    ev = json.loads((root / "case.json").read_text())["evidence"]
    rid = next(e["evidence_id"] for e in ev if e["path"].endswith("README.txt"))
    pid = next(e["evidence_id"] for e in ev if e["path"].endswith("support.csv"))
    assert main(["evidence", "annotate", str(root), str(pid), "--acknowledge-not-parsed"]) == 3
    assert main(["evidence", "annotate", str(root), str(rid), "--acknowledge-not-parsed"]) == 0
    capsys.readouterr()
    assert main(["sendgrid", "report", str(root)]) == 0
    err = capsys.readouterr().err
    assert f"NOTE: Evidence {rid} (evidence/support.zip!README.txt) was not parsed" in err
    assert "acknowledged as not needed" in err
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    item = next(i for i in js["headline_items"] if "README.txt" in i["text"])
    assert item["attention"] is False
    # intaking the zip again (other options) keeps the acknowledgment while the reason stays the same
    assert intake(root, zp, requested_start=W0, requested_end=W1, filter="k", encoding="utf-8") in OK
    ev = json.loads((root / "case.json").read_text())["evidence"]
    member = next(e for e in ev if e["evidence_id"] == rid)
    assert len(member["retries"]) == 1 and member.get("acknowledged_not_parsed") is True
    assert member["annotations"][0]["changes"]["acknowledged_not_parsed"] == {"old": None, "new": True}
    assert main(["evidence", "annotate", str(root), str(rid), "--no-acknowledge-not-parsed"]) == 0
    assert main(["sendgrid", "report", str(root)]) == 1
    assert main(["verify", str(root)]) in OK


def test_repeated_clicks_in_one_second_are_matched_pairwise(tmp_path):
    root = new_case(tmp_path)
    clicks = [row(T0, 1, event="click", url="https://a.example/x"),
              row(T0, 1, event="click", url="https://b.example/y")]
    a = write_csv(root / "evidence" / "a.csv", [row(T0, 1)] + clicks)
    b = write_csv(root / "evidence" / "b.csv", _support_rows(clicks), header=HEADER + ["sg_event_id"])
    assert intake(root, a, requested_start=W0, requested_end=W1, filter="k") in OK
    assert intake(root, b, requested_start=W0, requested_end=W1, filter="k") in OK
    data = report(root)
    assert data["summary"]["totals"]["records"] == 3
    assert data["cross_file"]["same_event_in_several_files_after_dedup"] == 0
