"""The time model (valkyrie_ir.timemodel): ts_role, ts_basis, the timestamp columns and knowledge/m365/boundaries.json.

Fixtures: the boundaries file checked here is the package's own knowledge file, whose entries carry the claim tags
of the v0.3.0 design ([A16], [A10], [C10], [F6]); the broken files are SYNTHETIC, written in this file. The field
maps are illustrations, not a vendor's schema.
"""

import json
import re
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from valkyrie_ir import coverage as cv
from valkyrie_ir import fields as fl
from valkyrie_ir import timemodel as tm

ROOT = Path(__file__).resolve().parents[1]


def test_the_roles_bases_and_columns_are_the_designs():
    assert tm.TS_ROLES == ("occurred", "recorded", "collected", "ingested", "unstated")
    assert tm.TS_BASES == ("offset_in_value", "utc_by_column", "assumed", "format_stated", "utc_by_schema")
    assert tm.TS_PRECISIONS == ("s", "ms", "subsecond", "minute", "day")
    assert [c for c, _ in tm.TS_COLUMNS] == ["ts_raw", "ts_utc", "ts_precision", "ts_assumed_tz", "ts_role",
                                            "ts_basis"]
    assert tm.FAMILIES == cv.FAMILIES


def test_the_timestamp_columns_extend_those_of_sg_event():
    from valkyrie_ir import store
    sg_event = store.SCHEMA.split("CREATE TABLE IF NOT EXISTS sg_event")[1].split(");")[0]
    for name, kind in tm.TS_COLUMNS[:4]:
        assert re.search(rf"^\s+{name}\s+{kind}\b", sg_event, re.M), name
    duckdb = pytest.importorskip("duckdb")
    con = duckdb.connect()
    con.execute(f"CREATE TABLE t (evidence_id INTEGER NOT NULL,\n{tm.ts_columns_sql()})")
    assert [r[0] for r in con.execute("DESCRIBE t").fetchall()] == ["evidence_id"] + [c for c, _ in tm.TS_COLUMNS]


@pytest.mark.parametrize("kw, basis", [
    ({"offset_in_value": True, "utc_by_column": False, "tz_assumed": False, "format_stated": False},
     "offset_in_value"),
    ({"offset_in_value": False, "utc_by_column": True, "tz_assumed": False, "format_stated": False},
     "utc_by_column"),
    ({"offset_in_value": False, "utc_by_column": False, "tz_assumed": True, "format_stated": False}, "assumed"),
    ({"offset_in_value": False, "utc_by_column": True, "tz_assumed": False, "format_stated": True},
     "format_stated"),
    ({"offset_in_value": True, "utc_by_column": False, "tz_assumed": False, "format_stated": True},
     "format_stated"),
    ({"offset_in_value": False, "utc_by_column": False, "tz_assumed": True, "format_stated": True}, "assumed"),
    ({"offset_in_value": True, "utc_by_column": False, "tz_assumed": True, "format_stated": False},
     "offset_in_value"),     # a zone given with --assume-tz is not used for a value with an offset
    ({"offset_in_value": True, "utc_by_column": True, "tz_assumed": False, "format_stated": False},
     "utc_by_column"),
])
def test_ts_basis_names_the_weakest_step_that_placed_the_value(kw, basis):
    assert tm.ts_basis(**kw) == basis
    assert tm.ts_assumed_tz(basis) is (basis == "assumed")


def test_a_value_the_schema_states_is_utc_has_its_own_basis():
    """The UAL CreationTime: no offset in the value, UTC by the schema page."""
    kw = {"offset_in_value": False, "utc_by_column": False, "format_stated": False}
    assert tm.ts_basis(**kw, tz_assumed=False, utc_by_schema=True) == "utc_by_schema"
    assert tm.ts_basis(**kw, tz_assumed=True, utc_by_schema=True) == "utc_by_schema"   # --assume-tz is not used
    assert tm.ts_basis(offset_in_value=True, utc_by_column=False, tz_assumed=False, format_stated=False,
                       utc_by_schema=True) == "offset_in_value"
    assert not tm.ts_assumed_tz("utc_by_schema")


def test_a_value_nothing_places_in_utc_has_no_basis():
    with pytest.raises(ValueError):
        tm.ts_basis(offset_in_value=False, utc_by_column=False, tz_assumed=False, format_stated=True)
    with pytest.raises(ValueError):
        tm.ts_assumed_tz("guessed")
    with pytest.raises(ValueError):
        tm.check_ts_role("activity")
    assert tm.check_ts_role("unstated") == "unstated"


def test_a_field_map_declares_the_ts_role_of_each_time_field():
    m = fl.FieldMap("example.shape", (fl.FieldSpec("creation_time", "CreationTime", "time", ts_role="unstated"),
                                      fl.FieldSpec("logged", "Logged", "time", ts_role="recorded")))
    assert m.check().field("creation_time").ts_role == "unstated"
    for spec, problem in [(fl.FieldSpec("t", "T", "time"), "declares no ts_role"),
                          (fl.FieldSpec("t", "T", "time", ts_role="activity"), "declares no ts_role"),
                          (fl.FieldSpec("op", "Op", "other", ts_role="occurred"), "only time fields")]:
        assert any(problem in p for p in fl.FieldMap("example.shape", (spec,)).problems())


# ----- boundaries ----------------------------------------------------------------------------------------------

def test_the_boundaries_file_holds_the_designs_four_boundaries():
    bs = tm.boundaries()
    assert [(b.id, b.date, b.precision, b.claims, b.used_in) for b in bs] == [
        ("audit_standard_retention_180_days", "2023-10-17", "day", ("A16",), "0.3.0"),
        ("signinactivity_last_successful_from", "2023-12-01", "day", ("A10",), "0.3.1"),
        ("signinactivity_non_interactive_from", "2020-05", "month", ("A10",), "0.3.1"),
        ("smtp_auth_basic_off_by_default", "2026-12", "month_end", ("C10", "F6"), "0.3.1")]
    for b in bs:
        assert b.sources and all(s["url"].startswith("https://") for s in b.sources)
        assert set(b.claims) <= {c for s in b.sources for c in s["claims"]}
    a16 = tm.boundary("audit_standard_retention_180_days")
    assert a16.kind == "retention" and a16.family == "ual"
    assert (a16.get("retention_before_days"), a16.get("retention_from_days")) == (90, 180)
    assert a16.sources[0]["url"] == "https://learn.microsoft.com/purview/audit-log-retention-policies"
    with pytest.raises(KeyError):
        tm.boundary("no-such-boundary")


def test_the_boundaries_file_is_packaged():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    line = re.search(r'^"valkyrie_ir.knowledge" = \[(.*)\]$', text, re.M)
    assert line and '"m365/*.json"' in line.group(1)


def test_a_day_boundary_reads_on_either_side():
    a16 = tm.boundary("audit_standard_retention_180_days")
    assert a16.on_or_after(date(2023, 10, 16)) is False
    assert a16.on_or_after(date(2023, 10, 17)) is True
    assert a16.span() == (date(2023, 10, 17), date(2023, 10, 17))


def test_a_month_boundary_leaves_its_month_undecided():
    may = tm.boundary("signinactivity_non_interactive_from")
    assert may.span() == (date(2020, 5, 1), date(2020, 5, 31))
    assert may.on_or_after(date(2020, 4, 30)) is False
    assert may.on_or_after(date(2020, 5, 1)) is None
    assert may.on_or_after(date(2020, 5, 31)) is None
    assert may.on_or_after(date(2020, 6, 1)) is True
    smtp = tm.boundary("smtp_auth_basic_off_by_default")
    assert smtp.span() == (date(2026, 12, 1), date(2026, 12, 31))
    assert smtp.on_or_after(date(2026, 12, 15)) is None
    assert smtp.on_or_after(date(2027, 1, 1)) is True


def test_the_retention_boundary_gives_the_audit_standard_retention_of_the_coverage_model():
    a16 = tm.boundary("audit_standard_retention_180_days")
    r = cv.Retention((cv.RetentionSegment(None, days=a16.get("retention_before_days")),
                      cv.RetentionSegment(date.fromisoformat(a16.date), days=a16.get("retention_from_days"))),
                     basis=a16.claims)
    utc = timezone.utc
    assert r.earliest_end(datetime(2023, 10, 16, 23, 59, tzinfo=utc)) == datetime(2024, 1, 14, 23, 59, tzinfo=utc)
    assert r.earliest_end(datetime(2023, 10, 17, tzinfo=utc)) == datetime(2024, 4, 14, tzinfo=utc)


BASE = {"schema_version": 1, "as_of": "2026-11-11",
        "sources": [{"id": "p", "url": "https://example.invalid/p", "checked": "2026-11-11", "page_updated": "2026-01-01",
                     "claims": ["A1"]}],
        "entries": [{"id": "e", "date": "2024-02-29", "precision": "day", "kind": "retention", "family": "ual",
                     "statement": "s", "claims": ["A1"], "sources": ["p"], "used_in": "0.3.0"}]}


def _with(path, **changes):
    doc = json.loads(json.dumps(BASE))
    for k, v in changes.items():
        if k.startswith("entry_"):
            doc["entries"][0][k[6:]] = v
        elif k.startswith("source_"):
            doc["sources"][0][k[7:]] = v
        else:
            doc[k] = v
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_a_valid_synthetic_file_loads(tmp_path):
    (b,) = tm.load_boundaries(_with(tmp_path / "b.json"))
    assert b.span() == (date(2024, 2, 29), date(2024, 2, 29))


@pytest.mark.parametrize("change, problem", [
    ({"schema_version": 2}, "schema_version"),
    ({"as_of": "soon"}, "as_of"),
    ({"as_of": "2026-11-11\n"}, "as_of"),
    ({"entry_id": "e\n"}, "has no id"),
    ({"entry_date": "2023-02-29"}, "is not a date"),
    ({"entry_date": "2024-02"}, "does not match precision"),
    ({"entry_precision": "week"}, "precision"),
    ({"entry_claims": []}, "claim tags"),
    ({"entry_claims": ["Z9"]}, "claim tags"),
    ({"entry_sources": ["q"]}, "not listed"),
    ({"entry_used_in": "0.4"}, "used_in"),
    ({"entry_family": "teams"}, "family"),
    ({"entry_statement": " "}, "statement"),
    ({"source_url": "http://example.invalid/p"}, "https URL"),
    ({"source_page_updated": None}, "page_updated"),
    ({"entries": []}, "entries"),
])
def test_a_broken_boundaries_file_is_refused(tmp_path, change, problem):
    with pytest.raises(ValueError) as e:
        tm.load_boundaries(_with(tmp_path / "b.json", **change))
    assert problem in str(e.value)
