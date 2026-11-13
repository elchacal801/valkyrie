"""``intake --source m365-ual`` for ``ual.mgmt_api_json``, a content blob of the Office 365 Management Activity API:
recognition, records read as the common schema, rejects, the cap check (never decided from a blob), verify, and the
JSON UAL shapes that have no parser. Fixtures: synthetic and schema-derived, built by tests/m365_ual_fixtures.py
(its docstring names the pages); none is a capture."""

import json
from pathlib import Path

import duckdb
import pytest

from tests import m365_ual_fixtures as fx
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import ual


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _file(root: Path, name: str, data: bytes) -> Path:
    p = root / "evidence" / name
    p.write_bytes(data)
    p.chmod(0o444)
    return p


def _intake(root, path, *extra):
    return main(["intake", str(root), str(path), "--source", "m365-ual", "--collected-utc", "2026-10-20T00:00:00Z",
                 *extra])


def _entries(root):
    return json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]


def _q(root, sql):
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


def test_a_content_blob_is_recognized_read_and_never_decided_against_a_cap(tmp_path, capsys):
    root = _case(tmp_path)
    recs = [fx.audit_data(i) for i in range(3)] + [fx.aad_record(3, [{"ID": "admin@contoso.example", "Type": 5}])]
    f = _file(root, "blob.json", fx.mgmt_bytes(recs))
    assert _intake(root, f) == 1
    io = capsys.readouterr()
    assert "shape ual.mgmt_api_json (schema-derived), collector mgmt-activity-api (recognized)" in io.out
    assert "cap state not_evaluable" in io.out and "NextPageUri" in io.out
    (e,) = _entries(root)
    assert e["shape"] == "ual.mgmt_api_json" and e["records_parsed"] == 4 and e["records_rejected"] == 0
    assert e["columns"] == [] and e["columns_mapped"] == [] and "cap_not_evaluable" in e["qualifiers"]
    assert e["cap"]["sources"] == ["mgmt-api.next-page-uri"] and e["tenant_ids"] == [fx.TENANT]
    assert e["observed_first_utc"] == "2026-10-01T08:00:00Z"
    rows = _q(root, "SELECT ordinal, line, part, ual_id, record_type, operation, ts_role, ts_basis, audit_data_state "
                    "FROM m365_ual ORDER BY ordinal")
    assert rows[0] == (1, 2, 1, fx.record_id_of(0), "50", "MailItemsAccessed", "recorded", "utc_by_schema", "populated")
    lines = [r[1] for r in rows]   # the line each element starts on
    text = f.read_text(encoding="utf-8").splitlines()
    assert lines[0] == 2 and lines == sorted(lines) and all(text[n - 1] == "  {" for n in lines)
    raw = json.loads(_q(root, "SELECT CAST(raw AS VARCHAR) FROM m365_ual WHERE ordinal = 4")[0][0])
    assert raw["Actor"] == [{"ID": "admin@contoso.example", "Type": 5}]
    assert main(["verify", str(root)]) == 0


def test_an_element_that_is_not_an_object_is_rejected(tmp_path):
    root = _case(tmp_path)
    f = _file(root, "blob.json", fx.mgmt_bytes([fx.audit_data(0), 5, None], indent=None))
    assert _intake(root, f) == 1
    (e,) = _entries(root)
    assert e["records_parsed"] == 1 and e["records_rejected"] == 2
    assert _q(root, "SELECT ordinal, error_type, error_message FROM m365_reject ORDER BY ordinal") == [
        (1, "not_object", "element 2 of the array is not a JSON object"),
        (2, "not_object", "element 3 of the array is not a JSON object")]
    assert main(["verify", str(root)]) == 0


def test_an_array_without_the_common_schema_needs_its_shape_stated(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "blob.json", fx.mgmt_bytes([{"Id": "x", "Operation": "y"}]))
    assert _intake(root, f) == 3
    assert "give --shape ual.mgmt_api_json" in capsys.readouterr().err and _entries(root) == []
    assert _intake(root, f, "--shape", "ual.mgmt_api_json") == 1
    (e,) = _entries(root)
    assert e["collector_basis"] == "stated by analyst, not reproduced"
    assert e["field_states"]["creation_time"] == {"not_in_export": 1}


@pytest.mark.parametrize("data, extra, words", [
    (fx.mgmt_bytes([{**fx.audit_data(0), "AuditData": "{}"}]), (), "ual.sual_json"),
    (json.dumps({"value": [fx.audit_data(0)]}).encode(), (), "not shown to be auditLogRecord objects"),
    (b"".join(json.dumps(fx.audit_data(i)).encode() + b"\n" for i in range(2)), (), "audit records one per line"),
    (fx.mgmt_bytes([fx.audit_data(0)]), ("--shape", "ual.sual_csv"), "is a CSV shape"),
    (b"[1, ", (), "element 2 of the array"),
    (fx.mgmt_bytes([fx.audit_data(0)]), ("--shape", "ual.sual_json"), "no parser in this version reads that shape"),
])
def test_the_json_shapes_without_a_parser_are_refused_and_nothing_changes(tmp_path, capsys, data, extra, words):
    root = _case(tmp_path)
    f = _file(root, "x.json", data)
    before = (root / "case.json").read_bytes()
    assert _intake(root, f, *extra) == 3
    assert words in capsys.readouterr().err
    assert (root / "case.json").read_bytes() == before


def test_verify_finds_a_changed_record_of_a_blob(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "blob.json", fx.mgmt_bytes([fx.audit_data(i) for i in range(2)]))
    assert _intake(root, f) == 1
    con = duckdb.connect(str(Case.open(root).db_path))
    try:
        con.execute("UPDATE m365_ual SET operation = 'Other' WHERE ordinal = 1")
    finally:
        con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    assert "1 m365_ual row(s) fail the check of columns" in capsys.readouterr().out


def test_inspect_reads_a_blob(tmp_path, capsys):
    p = tmp_path / "blob.json"
    p.write_bytes(fx.mgmt_bytes([fx.audit_data(0)]))
    assert main(["m365", "inspect", str(p)]) == 1
    out = capsys.readouterr().out
    assert "family m365-ual, shape ual.mgmt_api_json" in out and "jo@contoso.example" not in out


def test_the_shapes_with_and_without_a_parser():
    assert ual.SHAPES == ("ual.purview_csv", "ual.sual_csv", "ual.mgmt_api_json", "ual.auditlogquery_json")
    assert ual.NO_PARSER == ("ual.sual_json", "ual.mes_csv", "ual.mes_json")
