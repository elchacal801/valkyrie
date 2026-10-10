"""Tests for coverage, de-duplication and column mapping in the SendGrid report.

Every input here is a small SYNTHETIC CSV, zip or Stats API JSON built inline; none is a capture of real SendGrid
output.
"""

import csv
import json

import pytest

duckdb = pytest.importorskip("duckdb")

from tests.test_valkyrie_ir_sendgrid import (  # noqa: E402
    HEADER, OK, T0, intake, md_text, new_case, report, row, write_csv)
from valkyrie_ir.cli import main  # noqa: E402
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

def test_organisations_table_names_its_count_domains_and_the_method_names_the_400_day_rule(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + i, i, email=f"user{i}@northgate.example") for i in range(3)]
    f = write_csv(root / "evidence" / "a.csv", rows)
    assert intake(root, f, requested_start=W0, requested_end=W1, filter="k") in OK
    data = report(root)
    md = md_text(root)
    org = data["targeting"]["organisations"]["top"][0]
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
    assert cf["exact_duplicates_removed"] == [{"evidence_id": 2, "duplicate_of_evidence_id": 1, "records": 10}]
    assert cf["same_event_in_several_files_after_dedup"] == 0
    t = data["summary"]["totals"]
    assert t["records"] == 30 and t["processed_records"] == 30 and t["messages"] == 30
    assert data["summary"]["inventories"]["originating_ips"]["top"][0]["processed"] == 30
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
    # the key ID stays on the records kept from the second export only (the first export's copy is the one kept)
    keys = data["summary"]["inventories"]["api_keys"]["top"]
    assert keys[0]["api_key_id"] == "SG.key" and keys[0]["records"] == 10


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
    assert "hold different values in a field both exports fill" in item and "too high" in item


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
