"""``intake --source m365-ual`` for ``ual.auditlogquery_json``, the records of a Microsoft Graph auditLogQuery, with
``--query-object`` (decision Q27 of the owner, M3 run 3): recognition, records read from ``auditData``, the tenant of
each record, rejects, a defect fixture for each cap signal of the path (isRecordCountLimitExceeded true with a
succeeded status, 1,000,000 records, recordCountLimit, @odata.nextLink) and the not_evaluable and not_capped cases,
verify and inspect. Fixtures: synthetic and schema-derived, built by tests/m365_ual_fixtures.py (its docstring names
the auditLogRecord, List records and auditLogQuery pages); none is a capture."""

import json
from pathlib import Path

import duckdb
import pytest

from tests import m365_ual_fixtures as fx
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import graph, ual
from valkyrie_ir.m365.ual import caps


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _file(root: Path, name: str, data) -> Path:
    p = root / "evidence" / name
    p.write_bytes(data if isinstance(data, bytes) else json.dumps(data, indent=2).encode("utf-8"))
    p.chmod(0o444)
    return p


def _intake(root, path, *extra):
    return main(["intake", str(root), str(path), "--source", "m365-ual", "--collected-utc", "2026-10-20T00:00:00Z",
                 *extra])


def _entries(root):
    return json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]


def _records(n, **kw):
    return fx.records_body([fx.audit_log_record(i) for i in range(n)], **kw)


def test_records_are_recognized_and_read_from_audit_data(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "records.json", _records(3))
    q = _file(root, "query.json", fx.query_object())
    assert _intake(root, f, "--query-object", str(q), "--request", fx.records_request()) == 0
    io = capsys.readouterr()
    assert "auditLogQuery 168ec429" in io.out and "isRecordCountLimitExceeded false" in io.out
    assert "jo@contoso.example" not in io.out + io.err and "192.0.2.10" not in io.out + io.err
    (e,) = _entries(root)
    assert e["shape"] == "ual.auditlogquery_json" and e["shape_status"] == "schema-derived"
    assert e["collector"] == "graph-auditlogquery" and e["collector_basis"] == "recognized"
    assert e["records_parsed"] == 3 and e["records_audit_data_not_read"] == 0
    assert e["query_id"] == fx.QUERY_ID and e["query_id_basis"] == "odata_context" and e["api_version"] == "v1.0"
    assert e["cap_state"] == "not_capped" and "isRecordCountLimitExceeded false" in e["cap_basis"][-1]
    assert e["sidecars"][0]["role"] == "query object" and e["sidecars"][0]["path"] == "evidence/query.json"
    scope = e["filter_scope"]["query_object"]
    assert scope["filters"] == {"recordTypeFilters": ["exchangeItem"], "operationFilters": ["MailItemsAccessed"],
                                "userPrincipalNameFilters": 1, "ipAddressFilters": 1}
    assert "jo@contoso.example" not in (root / "case.json").read_text(encoding="utf-8")
    assert "filter_unrecorded" not in e["qualifiers"] and "stated_by_analyst" in e["qualifiers"]
    assert e["field_states"]["id"] == {"populated": 3} and e["tenant_ids"] == [fx.TENANT]
    assert e["columns_mapped"] == [] and e["columns"] == []   # no CSV column: each record's auditData is read
    assert "auditlogquery.limit-flag" in e["cap_basis"][-1]
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        rows = con.execute("SELECT ual_id, operation, ts_basis, json_extract_string(raw, '$.service') FROM m365_ual "
                           "ORDER BY ordinal").fetchall()
    finally:
        con.close()
    assert rows[0] == (fx.record_id_of(0), "MailItemsAccessed", "utc_by_schema", "Exchange")
    log = [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]
    assert "evidence/query.json" in {i["path"] for i in log[-1]["inputs"]}
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("query, records, extra, words", [
    # the defect fixtures: each signal of the path yields capped
    (dict(exceeded=True, status="succeeded"), 3, (), "isRecordCountLimitExceeded is true"),
    (dict(limit=3), 3, (), "recordCountLimit"),
    (dict(), 3, ("next",), "@odata.nextLink"),
])
def test_each_cap_signal_of_the_path_yields_capped(tmp_path, query, records, extra, words):
    root = _case(tmp_path)
    f = _file(root, "records.json", _records(records, next_link="next" in extra))
    q = _file(root, "query.json", fx.query_object(**query))
    assert _intake(root, f, "--query-object", str(q), "--request", fx.records_request()) == 1
    (e,) = _entries(root)
    assert e["cap_state"] == "capped" and any(words in b for b in e["cap_basis"])


def test_one_million_records_are_capped_with_or_without_the_query_object():
    """The record count of the baseline allocation (auditlogquery.records-per-query): a pure check over the count, as
    the other million-row caps are checked (tests/test_valkyrie_ir_m365_ual_caps.py)."""
    page = graph.Page(1, 1, [], context="x")
    for query in (None, ual.read_query_object(json.dumps(fx.query_object(limit=None)).encode())):
        got = caps.decide_query([page], 1_000_000, request=None, part_of=None, query=query, query_ids=[fx.QUERY_ID])
        assert got["cap_state"] == "capped" and "auditlogquery.records-per-query" in got["cap_basis"][0]
    got = caps.decide_query([page], 999_999, request=graph.parse_request(fx.records_request()), part_of=None,
                            query=None, query_ids=[fx.QUERY_ID])
    assert got["cap_state"] == "not_evaluable"


@pytest.mark.parametrize("query, extra, words", [
    (None, (), "no query object is recorded"),
    (dict(exceeded=None), (), "absence is not read as false"),
    (dict(status="running"), (), "status is running"),
    (dict(), ("no-request",), "no request line is recorded"),
    (dict(), ("later",), "$skiptoken or $skip"),
    (dict(), ("part",), "--part-of"),
])
def test_without_a_deciding_signal_the_cap_is_not_evaluable(tmp_path, query, extra, words):
    root = _case(tmp_path)
    f = _file(root, "records.json", _records(2))
    args = []
    if query is not None:
        args += ["--query-object", str(_file(root, "query.json", fx.query_object(**query)))]
    if "no-request" not in extra:
        args += ["--request", fx.records_request(query="?$skiptoken=x" if "later" in extra else "")]
    if "part" in extra:
        args += ["--part-of", "query export"]
    assert _intake(root, f, *args) == 1
    (e,) = _entries(root)
    assert e["cap_state"] == "not_evaluable" and "cap_not_evaluable" in e["qualifiers"]
    assert any(words in b for b in e["cap_basis"]), e["cap_basis"]


def test_several_bodies_are_not_evaluable_and_a_next_link_in_the_last_is_capped(tmp_path):
    root = _case(tmp_path)
    bodies = [_records(2, next_link=True), fx.records_body([fx.audit_log_record(5)])]
    f = _file(root, "pages.jsonl", b"".join(json.dumps(b).encode() + b"\n" for b in bodies))
    q = _file(root, "query.json", fx.query_object())
    assert _intake(root, f, "--query-object", str(q), "--request", fx.records_request()) == 1
    (e,) = _entries(root)
    assert e["records_parsed"] == 3 and e["layout"] == "json_lines" and e["response_bodies"] == 2
    assert e["cap_state"] == "not_evaluable" and "2 response bodies" in e["cap_basis"][0]
    bodies[1]["@odata.nextLink"] = bodies[0]["@odata.nextLink"]
    g = _file(root, "pages2.jsonl", b"".join(json.dumps(b).encode() + b"\n" for b in bodies))
    assert _intake(root, g, "--query-object", str(q), "--request", fx.records_request()) == 1
    assert _entries(root)[1]["cap_state"] == "capped"


def test_a_wrapped_query_object_as_the_get_example_shows_it_is_read(tmp_path):
    facts = ual.read_query_object(json.dumps(fx.query_object(wrapped=True)).encode())
    assert facts["id"] == fx.QUERY_ID and facts["is_record_count_limit_exceeded"] is False
    assert facts["filters"]["userPrincipalNameFilters"] == 1 and facts["keys_not_in_schema"] == 0


@pytest.mark.parametrize("data, words", [
    (b"[1]", "not a JSON object"),
    (json.dumps({"@odata.type": "#microsoft.graph.security.auditLogRecord", "id": "x"}).encode(),
     "not that of an auditLogQuery"),
    (json.dumps({"status": "succeeded"}).encode(), "no id"),
    (json.dumps({"id": "x", "isRecordCountLimitExceeded": "false"}).encode(), "not true or false"),
    (b"{", "does not parse"),
])
def test_a_query_object_that_is_not_one_is_refused(data, words):
    with pytest.raises(ual.QueryObjectError, match=words):
        ual.read_query_object(data)


def test_mismatched_query_ids_and_options_on_other_shapes_are_refused(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "records.json", _records(1))
    other = _file(root, "other.json", fx.query_object(query_id="aaaaaaaa-0000-4000-8000-000000000001"))
    before = (root / "case.json").read_bytes()
    assert _intake(root, f, "--query-object", str(other)) == 3
    assert "another auditLogQuery" in capsys.readouterr().err
    assert _intake(root, f, "--request", fx.records_request(query_id="aaaaaaaa-0000-4000-8000-000000000001")) == 3
    assert "another auditLogQuery" in capsys.readouterr().err
    assert _intake(root, f, "--request", "GET https://graph.microsoft.com/v1.0/auditLogs/signIns") == 3
    assert "not the records of an auditLogQuery" in capsys.readouterr().err
    csv = _file(root, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(1)))
    assert _intake(root, csv, "--query-object", str(other)) == 3
    assert "apply to the records of a Graph auditLogQuery" in capsys.readouterr().err
    assert (root / "case.json").read_bytes() == before
    assert main(["intake", str(root), str(f), "--source", "entra-audit", "--query-object", str(other)]) == 3
    assert "--query-object does not apply to --source entra-audit" in capsys.readouterr().err


def test_records_without_a_marker_need_the_shape_and_a_missing_audit_data_is_counted(tmp_path, capsys):
    root = _case(tmp_path)
    recs = [{"id": "r1", "organizationId": fx.TENANT, "operation": "x"},
            {"id": "r2", "organizationId": fx.TENANT, "auditData": {"@odata.type": "microsoft.graph.security.auditData"}},
            7]
    f = _file(root, "records.json", fx.records_body(recs, query_id=None))
    assert _intake(root, f) == 3
    assert "not shown to be auditLogRecord objects" in capsys.readouterr().err
    assert _intake(root, f, "--shape", "ual.auditlogquery_json") == 1
    (e,) = _entries(root)
    assert e["records_parsed"] == 2 and e["records_rejected"] == 1 and e["records_audit_data_not_read"] == 2
    assert e["field_states"]["audit_data"] == {"not_in_export": 1, "absent_or_empty": 1}
    assert e["tenant_ids"] == [fx.TENANT] and e["query_id"] is None and e["query_id_basis"] == "not shown"
    assert main(["verify", str(root)]) == 0


def test_a_record_whose_organization_id_names_another_tenant_is_refused(tmp_path, capsys):
    root = _case(tmp_path)
    ok = _file(root, "a.json", _records(1))
    assert _intake(root, ok) == 1
    rec = fx.audit_log_record(2, organizationId="1a2b3c4d-0000-4000-8000-00000000beef")
    f = _file(root, "b.json", fx.records_body([rec]))
    assert _intake(root, f) == 3
    assert "allow-other-tenant" in capsys.readouterr().err
    assert len(_entries(root)) == 1


def test_inspect_reads_records_with_their_query_object(tmp_path, capsys):
    p = tmp_path / "records.json"
    p.write_text(json.dumps(_records(2)))
    q = tmp_path / "q.json"
    q.write_text(json.dumps(fx.query_object(exceeded=True)))
    assert main(["m365", "inspect", str(p), "--query-object", str(q)]) == 1
    out = capsys.readouterr().out
    assert "family m365-ual, shape ual.auditlogquery_json" in out and "cap state capped" in out
    assert "the auditData of each auditLogRecord read as an audit record" in out and "columns mapped" not in out
    assert "isRecordCountLimitExceeded true" in out
    assert "jo@contoso.example" not in out
