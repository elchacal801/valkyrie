"""The caps of the Unified Audit Log paths (design section 4.2), each with a defect fixture that yields ``capped``,
and the rules of section 5.3: a cap per export, a capped part keeps the file capped, a file of several exports or a
declared part is not evaluable unless a signal of the collector decides it, and a count at a cap is capped even when
the true total may equal it. Fixtures: synthetic and schema-derived (tests/m365_ual_fixtures.py), built when the test
runs; none is a capture. The 1,000,000-row Purview cap is checked on the cap function with counts, not with a file
of that size."""

import gzip
import json

import pytest

from tests import m365_ual_fixtures as fx
from valkyrie_ir.cli import main
from valkyrie_ir.knowledge import dated
from valkyrie_ir.m365.ual import caps

P = caps.Part


def _case(tmp_path):
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _intake(root, name, data, *extra):
    p = root / "evidence" / name
    p.write_bytes(gzip.compress(data, compresslevel=1) if name.endswith(".gz") else data)
    p.chmod(0o444)
    rc = main(["intake", str(root), str(p), "--source", "m365-ual", *extra])
    entries = json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]
    return rc, (entries[-1] if entries else None)


def test_the_caps_come_from_the_knowledge_file():
    kf = dated.m365("collectors")
    assert dict(caps.caps(caps.PURVIEW_CAPS)) == {"purview-portal.export-cap-standard": 50000,
                                                  "purview-portal.export-cap-premium": 1000000}
    assert dict(caps.caps(caps.SUAL_CAPS)) == {"sual.result-size": 5000, "sual.mixed-session-commands": 10000,
                                               "sual.return-large-set": 50000}
    for i in caps.SUAL_SIGNALS:
        assert kf.entry(i)["fact"] == "cap_signal"


# ----- Purview portal export -------------------------------------------------------------------------------------

@pytest.mark.parametrize("rows", [50000, 1000000])
def test_a_purview_export_at_either_cap_is_capped(rows):
    r = caps.decide("ual.purview_csv", [P(rows=rows)])
    assert r["cap_state"] == "capped" and "vendor_incomplete" in r["qualifiers"]
    assert caps.decide("ual.purview_csv", [P(rows=rows - 1)])["cap_state"] == "not_capped"


def test_a_purview_file_of_exactly_50000_rows_is_capped_end_to_end(tmp_path, capsys):
    root = _case(tmp_path)
    data = fx.csv_bytes(fx.PURVIEW_HEADER, [fx.purview_row(fx.audit_data(i)) for i in range(50000)])
    rc, e = _intake(root, "purview.csv.gz", data, "--shape", "ual.purview_csv")
    assert rc == 1 and e["cap_state"] == "capped" and e["records_parsed"] == 50000
    assert "purview-portal.export-cap-standard" in e["cap_basis"][0]
    assert "is capped" in capsys.readouterr().err


def test_two_purview_exports_in_one_file_are_not_evaluable_unless_one_is_capped(tmp_path):
    root = _case(tmp_path)
    rows = [fx.purview_row(fx.audit_data(i)) for i in range(6)]
    rc, e = _intake(root, "two.csv", fx.csv_bytes(fx.PURVIEW_HEADER, rows, repeat_header_before=(3,)),
                    "--shape", "ual.purview_csv")
    assert e["cap_state"] == "not_evaluable" and "cap_not_evaluable" in e["qualifiers"]
    assert e["header_repeats"] == 1 and e["cap_parts"] == [3, 3] and e["records_parsed"] == 6
    # a capped part keeps the file capped: merging never removes a code
    r = caps.decide("ual.purview_csv", [P(rows=50000), P(rows=10)])
    assert r["cap_state"] == "capped" and r["cap_basis"][0].startswith("part 1: 50,000 rows")


def test_a_declared_part_of_a_larger_export_is_not_evaluable(tmp_path):
    root = _case(tmp_path)
    rows = [fx.purview_row(fx.audit_data(i)) for i in range(3)]
    rc, e = _intake(root, "part.csv", fx.csv_bytes(fx.PURVIEW_HEADER, rows), "--shape", "ual.purview_csv",
                    "--part-of", "export of 1 October")
    assert e["cap_state"] == "not_evaluable" and "cap_not_evaluable" in e["qualifiers"]
    assert e["part_of"] == "export of 1 October"


# ----- Search-UnifiedAuditLog --------------------------------------------------------------------------------------

def test_a_session_of_exactly_5000_results_is_capped_end_to_end(tmp_path):
    root = _case(tmp_path)
    rc, e = _intake(root, "s5000.csv.gz", fx.csv_bytes(fx.SUAL_HEADER, fx.session(5000)))
    assert rc == 1 and e["cap_state"] == "capped" and "sual.result-size" in e["cap_basis"][0]


@pytest.mark.parametrize("n, entry", [(5000, "sual.result-size"), (10000, "sual.mixed-session-commands"),
                                      (50000, "sual.return-large-set")])
def test_a_session_at_each_cap_is_capped(n, entry):
    part = P(rows=n, result_index=list(range(1, n + 1)), result_count=[n] * n, has_result_columns=True)
    r = caps.decide("ual.sual_csv", [part])
    assert r["cap_state"] == "capped" and entry in r["cap_basis"][0]
    # also without the ResultIndex and ResultCount columns (--shape ual.sual_csv)
    r = caps.decide("ual.sual_csv", [P(rows=n)])
    assert r["cap_state"] == "capped" and entry in r["cap_basis"][0]


def test_a_session_of_exactly_50000_results_is_capped_end_to_end(tmp_path):
    root = _case(tmp_path)
    rc, e = _intake(root, "s50000.csv.gz", fx.csv_bytes(fx.SUAL_HEADER, fx.session(50000)))
    assert rc == 1 and e["cap_state"] == "capped" and "sual.return-large-set" in e["cap_basis"][0]
    assert e["records_parsed"] == 50000


def test_resultcount_above_the_rows_read_is_capped_end_to_end(tmp_path):
    root = _case(tmp_path)
    rc, e = _intake(root, "short.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(3, count=120)))
    assert rc == 1 and e["cap_state"] == "capped"
    assert e["cap_basis"] == ["session 1 (rows 3, ResultCount 120): ResultCount above the rows read "
                              "(sual.result-count)"]


def test_resultcount_above_the_rows_in_a_file_whose_order_hides_the_sessions(tmp_path):
    """A re-export that sorted the rows: each ResultCount is checked over every row that gives it."""
    root = _case(tmp_path)
    rows = fx.session(4) + fx.session(4, first=10)
    rows = [rows[i] for i in (0, 4, 1, 5, 2, 6, 7)]          # index 4 of the first session is in no row
    rc, e = _intake(root, "sorted.csv", fx.csv_bytes(fx.SUAL_HEADER, rows))
    assert e["cap_state"] == "not_evaluable" and "cap_not_evaluable" in e["qualifiers"]
    rows = [r for r in rows if not (r["ResultIndex"] == "3")]   # now index 3 is in no row of either session
    root2 = _case(tmp_path / "b")
    rc, e = _intake(root2, "sorted.csv", fx.csv_bytes(fx.SUAL_HEADER, rows))
    assert e["cap_state"] == "capped" and "1 of its ResultIndex values 1 to 4 are in no row" in e["cap_basis"][0]


def test_more_records_available_is_capped_end_to_end(tmp_path):
    root = _case(tmp_path)
    meta = json.dumps({"moreRecordsAvailable": True})
    rows = fx.session(2, extra={"AuditSearchRequestMetadata": meta})
    rc, e = _intake(root, "more.csv", fx.csv_bytes(fx.SUAL_HEADER + ["AuditSearchRequestMetadata"], rows))
    assert rc == 1 and e["cap_state"] == "capped" and "moreRecordsAvailable" in e["cap_basis"][0]


def test_sessions_whose_resultcount_equals_their_rows_are_not_capped(tmp_path):
    root = _case(tmp_path)
    rows = fx.session(3) + fx.session(2, first=10)
    rc, e = _intake(root, "two.csv", fx.csv_bytes(fx.SUAL_HEADER, rows), "--part-of", "slice 1")
    assert rc == 0 and e["cap_state"] == "not_capped"           # ResultCount decides each session, --part-of too
    assert len(e["cap_basis"]) == 2 and "assumption: ResultCount is the session total" in e["cap_basis"][0]


def test_without_resultcount_a_count_below_the_caps_is_not_evaluable(tmp_path):
    root = _case(tmp_path)
    header = ["CreationDate", "UserIds", "RecordType", "AuditData"]
    rows = [fx.sual_row(fx.audit_data(i), i + 1, 3) for i in range(3)]
    rc, e = _intake(root, "fewer.csv", fx.csv_bytes(header, rows), "--shape", "ual.sual_csv")
    assert rc == 1 and e["cap_state"] == "not_evaluable" and "-ResultSize used is not recorded" in e["cap_basis"][0]


def test_rows_without_a_number_in_resultindex_are_not_evaluable_and_never_not_capped():
    part = P(rows=2, result_index=[1, None], result_count=[1, None], has_result_columns=True)
    assert caps.decide("ual.sual_csv", [part])["cap_state"] == "not_evaluable"
    assert caps.decide("ual.sual_csv", [P(rows=0, has_result_columns=True)])["cap_state"] == "not_evaluable"


@pytest.mark.parametrize("shape", ["ual.purview_csv", "ual.sual_csv"])
def test_truncating_at_a_cap_makes_a_file_capped_and_adding_a_part_never_removes_it(shape):
    """The metamorphic rules of section 10.1 on the cap function."""
    for n in ((50000, 1000000) if shape == "ual.purview_csv" else (5000, 10000, 50000)):
        sual = shape == "ual.sual_csv"
        part = P(rows=n, result_index=list(range(1, n + 1)) if sual else [], result_count=[n] * n if sual else [],
                 has_result_columns=sual)
        assert caps.decide(shape, [part])["cap_state"] == "capped", (shape, n)
        assert caps.decide(shape, [part, P(rows=5, has_result_columns=sual)])["cap_state"] == "capped"
        assert caps.decide(shape, [part], part_of="x")["cap_state"] == "capped"
        # one row fewer is not capped by the count (and for a session, ResultCount then decides)
        short = P(rows=n - 1, result_index=list(range(1, n)) if sual else [], result_count=[n - 1] * (n - 1)
                  if sual else [], has_result_columns=sual)
        assert caps.decide(shape, [short])["cap_state"] == "not_capped"


# ----- rows that are not records, empty parts and unreadable signals count against the cap ------------------------

def test_a_rejected_row_counts_against_the_cap(tmp_path):
    from valkyrie_ir.m365 import pack
    rows = [fx.purview_row(fx.audit_data(i)) for i in range(49999)]
    data = fx.csv_bytes(fx.PURVIEW_HEADER, rows) + b'"one","cell short"\r\n'
    p = tmp_path / "p.csv"
    p.write_bytes(data)
    got = pack.read_file(p, "none", None, "ual.purview_csv", "p.csv")
    assert got["records"] == 49999 and got["rejects"] == 1
    r = caps.decide("ual.purview_csv", got["parts"])
    assert r["cap_state"] == "capped" and r["parts"] == [50000]


def test_a_rejected_row_of_a_session_makes_it_not_evaluable(tmp_path):
    from valkyrie_ir.m365 import pack
    data = fx.csv_bytes(fx.SUAL_HEADER, fx.session(3)) + b'"short"\r\n'
    p = tmp_path / "s.csv"
    p.write_bytes(data)
    r = caps.decide("ual.sual_csv", pack.read_file(p, "none", None, None, "s.csv")["parts"])
    assert r["cap_state"] == "not_evaluable" and "not a whole number" in " ".join(r["cap_basis"])


def test_a_header_repeated_at_the_end_is_a_second_export(tmp_path):
    root = _case(tmp_path)
    rows = [fx.purview_row(fx.audit_data(i)) for i in range(3)]
    data = fx.csv_bytes(fx.PURVIEW_HEADER, rows) + fx.csv_bytes(fx.PURVIEW_HEADER, [])
    rc, e = _intake(root, "trail.csv", data, "--shape", "ual.purview_csv")
    assert e["header_repeats"] == 1 and e["cap_parts"] == [3, 0] and e["cap_state"] == "not_evaluable"


@pytest.mark.parametrize("cell", ["{not json", "[true]", '{"moreRecordsAvailable": "yes"}'])
def test_an_unreadable_more_records_signal_is_not_evaluable(tmp_path, cell):
    root = _case(tmp_path)
    rows = fx.session(2, extra={"AuditSearchRequestMetadata": cell})
    rc, e = _intake(root, "m.csv", fx.csv_bytes(fx.SUAL_HEADER + ["AuditSearchRequestMetadata"], rows))
    assert e["cap_state"] == "not_evaluable" and "AuditSearchRequestMetadata cannot be read" in e["cap_basis"][0]
    # a cell that states false, or no cell, leaves ResultCount to decide
    root2 = _case(tmp_path / "b")
    rows = fx.session(2, extra={"AuditSearchRequestMetadata": json.dumps({"moreRecordsAvailable": False})})
    rows[1]["AuditSearchRequestMetadata"] = ""
    rc, e = _intake(root2, "m.csv", fx.csv_bytes(fx.SUAL_HEADER + ["AuditSearchRequestMetadata"], rows))
    assert e["cap_state"] == "not_capped"
