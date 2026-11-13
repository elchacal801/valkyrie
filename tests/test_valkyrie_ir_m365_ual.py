"""``intake --source m365-ual``: the Unified Audit Log CSV shapes, their records, field states, time model, identity
observations, tables, the m365_ual_unique view, verify and show. Fixtures: synthetic and schema-derived, built by
tests/m365_ual_fixtures.py (its docstring names the pages); none is a capture."""

import gzip
import json
from pathlib import Path

import duckdb
import pytest

from tests import m365_ual_fixtures as fx
from valkyrie_ir import case as case_mod
from valkyrie_ir import identity, registry, store
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import pack, ual


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _file(root: Path, name: str, data: bytes) -> Path:
    p = root / "evidence" / name
    p.write_bytes(gzip.compress(data) if name.endswith(".gz") else data)
    p.chmod(0o444)
    return p


def _intake(root, path, *extra):
    return main(["intake", str(root), str(path), "--source", "m365-ual", "--collected-utc", "2026-10-20T00:00:00Z",
                 *extra])


def _entries(root):
    return json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]


def _q(root, sql, params=()):
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        return con.execute(sql, list(params)).fetchall()
    finally:
        con.close()


# ----- registration ----------------------------------------------------------------------------------------------

def test_m365_ual_is_a_registered_source_type_of_the_m365_pack():
    s = registry.source_type("m365-ual")
    assert s is not None and s.pack == "m365" and s.store_schema == 3 and s.shapes == ual.SHAPES
    assert registry.pack_of("m365-ual").prefix == "m365_" and registry.problems() == []
    assert registry.tables_written("m365-ual") == pack.WRITES["m365-ual"] == ("m365_ual", "m365_reject", "m365_field_stats",
                                                                         "m365_identity_obs")
    assert pack.VIEW not in store.all_tables()          # a view holds no rows of its own
    assert case_mod.min_reader_needed({"evidence": [{"source_type": "m365-ual", "role": "parsed"}]}) == "0.3.0"
    assert all(t.startswith("m365_") for t in pack.TABLES)


# ----- the Search-UnifiedAuditLog shape -------------------------------------------------------------------------

def test_a_search_unifiedauditlog_export_is_recognized_read_and_verified(tmp_path, capsys):
    root = _case(tmp_path)
    rows = fx.session(3)
    f = _file(root, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, rows))
    assert _intake(root, f, "--filter", "-RecordType ExchangeItem", "--high-completeness", "yes") == 0
    out = capsys.readouterr().out
    assert "shape ual.sual_csv (schema-derived), collector search-unifiedauditlog (recognized)" in out
    assert "cap state not_capped" in out
    (e,) = _entries(root)
    assert e["shape"] == "ual.sual_csv" and e["shape_status"] == "schema-derived" and e["store_schema"] == 3
    assert e["records_parsed"] == 3 and e["records_rejected"] == 0 and e["cap_state"] == "not_capped"
    assert e["completeness_mode"] == "high_completeness" and e["filter_scope"] == {"stated": "-RecordType ExchangeItem"}
    assert e["tenant_ids"] == [fx.TENANT] and e["qualifiers"] == []
    assert e["observed_first_utc"] == "2026-10-01T08:00:00Z" and e["observed_last_utc"] == "2026-10-01T08:02:00Z"
    data = json.loads((root / "case.json").read_text(encoding="utf-8"))
    assert data["min_reader"] == "0.3.0"
    got = _q(root, "SELECT ordinal, line, part, ual_id, record_type, operation, workload, organization_id, ts_raw, "
                   "ts_utc, ts_precision, ts_assumed_tz, ts_role, ts_basis, user_id_raw, client_ip, session_id, "
                   "session_basis, app_id, result_index, result_count, audit_data_state FROM m365_ual ORDER BY 1")
    first = got[0]
    assert first[:9] == (1, 2, 1, fx.record_id_of(0), "50", "MailItemsAccessed", "Exchange", fx.TENANT,
                         "2026-10-01T08:00:00")
    assert first[10:] == ("s", False, "recorded", "utc_by_schema", "jo@contoso.example", "192.0.2.10",
                          "0a1b2c3d-0000-4000-8000-00000000aa01", "AppAccessContext.AADSessionId",
                          "00000002-0000-0ff1-ce00-000000000000", 1, 3, "populated")
    # raw keeps every cell, the Splunk columns among them, as written
    raw = json.loads(_q(root, "SELECT CAST(raw AS VARCHAR) FROM m365_ual WHERE ordinal = 1")[0][0])
    assert raw == {h: rows[0][h] for h in fx.SUAL_HEADER}
    assert main(["verify", str(root)]) == 0


def test_a_purview_export_needs_its_shape_stated(tmp_path, capsys):
    root = _case(tmp_path)
    data = fx.csv_bytes(fx.PURVIEW_HEADER, [fx.purview_row(fx.audit_data(i)) for i in range(4)])
    f = _file(root, "purview.csv", data)
    assert _intake(root, f) == 3
    err = capsys.readouterr().err
    assert "AuditData column without ResultIndex and ResultCount" in err and "--shape ual.purview_csv" in err
    assert _entries(root) == []
    assert _intake(root, f, "--shape", "ual.purview_csv") == 0
    (e,) = _entries(root)
    assert e["shape"] == "ual.purview_csv" and e["collector"] == "purview-portal"
    assert e["collector_basis"] == "stated by analyst, not reproduced" and "stated_by_analyst" in e["qualifiers"]
    assert e["cap_state"] == "not_capped" and e["records_parsed"] == 4
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("data, words", [
    (b'"CreationDate","UserIds"\r\n"1/1/2026","jo"\r\n', "no AuditData column"),
    (b'[{"Id": "x"}]', "the file holds JSON"),
    (b'{"value": []}', "not shown to be auditLogRecord objects"),
    (b'"AuditData","ResultIndex","ResultCount"\r\n"{\\"a\\":1}","1\r\n', "not a CSV line"),
    (b'"AuditData","AuditData","ResultIndex","ResultCount"\r\n', "given more than once"),
    (b'', "no header"),
    (b'"AuditData","ResultIndex","ResultCount"\r\n"\x81","1","1"\r\n', "not valid UTF-8"),
])
def test_a_file_the_reader_cannot_place_is_refused_and_nothing_changes(tmp_path, capsys, data, words):
    root = _case(tmp_path)
    f = _file(root, "x.csv", data)
    before = (root / "case.json").read_bytes()
    assert _intake(root, f) == 3
    assert words in capsys.readouterr().err
    assert (root / "case.json").read_bytes() == before


@pytest.mark.parametrize("argv, words", [
    (["--shape", "ual.sual_json"], "no parser in this version reads that shape"),
    (["--shape", "ual.purview_csv"], "has ResultIndex and ResultCount columns"),
    (["--map", "a=b"], "--map does not apply to --source m365-ual"),
    (["--ts-format", "%m/%d/%Y"], "--ts-format does not apply"),
    (["--part-of", " "], "--part-of: a label"),
])
def test_options_that_do_not_fit_are_refused(tmp_path, capsys, argv, words):
    root = _case(tmp_path)
    f = _file(root, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(2)))
    assert _intake(root, f, *argv) == 3
    assert words in capsys.readouterr().err and _entries(root) == []


def test_the_microsoft_365_options_are_refused_for_other_source_types(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "a.csv", b"network,asn,as_org,country\n192.0.2.0/24,64496,Example,NL\n")
    assert main(["intake", str(root), str(f), "--source", "ip-intel", "--shape", "ual.sual_csv"]) == 3
    assert "--shape does not apply to --source ip-intel" in capsys.readouterr().err


def test_high_completeness_applies_to_search_unifiedauditlog_output_only(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "p.csv", fx.csv_bytes(fx.PURVIEW_HEADER, [fx.purview_row(fx.audit_data(0))]))
    assert _intake(root, f, "--shape", "ual.purview_csv", "--high-completeness", "no") == 3
    assert "--high-completeness applies to Search-UnifiedAuditLog output" in capsys.readouterr().err
    root2 = _case(tmp_path / "b")
    f2 = _file(root2, "s.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(2)))
    assert _intake(root2, f2, "--high-completeness", "no") == 0
    (e,) = _entries(root2)
    assert e["completeness_mode"] == "default" and "completeness_mode_default" in e["qualifiers"]
    root3 = _case(tmp_path / "c")
    f3 = _file(root3, "s.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(2)))
    assert _intake(root3, f3) == 0
    (e,) = _entries(root3)
    assert e["completeness_mode"] == "unknown" and e["completeness_mode_basis"] == "not stated"


# ----- records kept as written, field states ---------------------------------------------------------------------

def test_records_whose_auditdata_cannot_be_read_are_stored_and_counted(tmp_path, capsys):
    root = _case(tmp_path)
    rows = fx.session(5)
    rows[1] = fx.sual_row(None, 2, 5, text="{not json")
    rows[2] = fx.sual_row(None, 3, 5, text="System.Object[]")
    rows[3] = fx.sual_row(None, 4, 5, text="")
    rows[4] = fx.sual_row(None, 5, 5, text='{"Id": "a", "Id": "b"}')    # a key given twice is not read
    f = _file(root, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, rows))
    assert _intake(root, f) == 1
    err = capsys.readouterr().err
    assert "4 record(s) whose AuditData could not be read" in err
    (e,) = _entries(root)
    assert e["records_parsed"] == 5 and e["records_audit_data_not_read"] == 4
    assert e["field_states"]["audit_data"] == {"populated": 1, "absent_or_empty": 1, "unparseable": 2,
                                               "serialization_damaged": 1}
    assert e["field_states"]["operation"] == e["field_states"]["audit_data"]
    stored = _q(root, "SELECT ordinal, audit_data_state, ual_id, ts_utc FROM m365_ual ORDER BY 1")
    assert [r[1] for r in stored] == ["populated", "unparseable", "serialization_damaged", "absent_or_empty",
                                      "unparseable"]
    assert all(r[2] is None and r[3] is None for r in stored[1:])
    stats = dict(((f, s), n) for f, s, n in _q(root, "SELECT field, state, n FROM m365_field_stats"))
    assert stats[("audit_data", "unparseable")] == 2 and stats[("creation_time", "populated")] == 1
    assert main(["verify", str(root)]) == 0


def test_a_field_missing_from_a_record_is_not_in_export_never_empty(tmp_path):
    root = _case(tmp_path)
    ad = fx.audit_data(0)
    del ad["AppAccessContext"]
    ad2 = fx.audit_data(1, ClientIP="", UserAgent=None)
    rows = [fx.sual_row(ad, 1, 3), fx.sual_row(ad2, 2, 3), fx.sual_row(fx.audit_data(2, ClientIP="198.51.100.7:443"),
                                                                        3, 3)]
    f = _file(root, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, rows))
    assert _intake(root, f) == 0
    (e,) = _entries(root)
    st = e["field_states"]
    assert st["aad_session_id"] == {"populated": 2, "not_in_export": 1}
    assert st["client_ip"] == {"populated": 2, "empty": 1}
    assert st["user_agent"] == {"not_in_export": 2, "null": 1}
    assert _q(root, "SELECT client_ip_raw, client_ip FROM m365_ual WHERE ordinal = 3") == [("198.51.100.7:443",
                                                                                           "198.51.100.7")]


@pytest.mark.parametrize("value, utc, precision, basis", [
    ("2026-10-01T08:00:00", "2026-10-01 08:00:00", "s", "utc_by_schema"),
    ("2026-10-01T08:00:00.123", "2026-10-01 08:00:00.123000", "ms", "utc_by_schema"),
    ("2026-10-01T08:00:00.1234567", "2026-10-01 08:00:00.123456", "subsecond", "utc_by_schema"),
    ("2026-10-01T10:00:00+02:00", "2026-10-01 08:00:00", "s", "offset_in_value"),
    ("2026-10-01T08:00:00Z", "2026-10-01 08:00:00", "s", "offset_in_value"),
])
def test_creation_time_is_a_recorded_time_placed_in_utc_by_the_schema(value, utc, precision, basis):
    t = ual.parse_time(value)
    assert str(t["ts_utc"]) == utc and t["ts_precision"] == precision and t["ts_basis"] == basis
    assert t["ts_role"] == "recorded" and t["ts_assumed_tz"] is False


@pytest.mark.parametrize("value", ["10/1/2026 8:00:00 AM", "2026-02-30T00:00:00", "", None, 1790000000])
def test_a_creation_time_that_does_not_parse_is_unparseable(value):
    assert ual.parse_time(value) is None
    d = ual.derive({"AuditData": json.dumps(fx.audit_data(0, CreationTime=value))}, "ual.sual_csv", "r")
    assert d.columns["ts_utc"] is None
    assert d.states["creation_time"] in ("unparseable", "empty", "null")


def test_a_row_with_the_wrong_number_of_cells_is_rejected_with_its_line(tmp_path, capsys):
    root = _case(tmp_path)
    good = fx.csv_bytes(fx.SUAL_HEADER, fx.session(2))
    data = good + b'"only","three","cells"\r\n'
    f = _file(root, "ual.csv", data)
    assert _intake(root, f) == 1
    assert "1 row(s) with more or fewer cells than the header" in capsys.readouterr().err
    (e,) = _entries(root)
    assert e["records_parsed"] == 2 and e["records_rejected"] == 1
    assert _q(root, "SELECT line, error_type, CAST(raw AS VARCHAR) FROM m365_reject") == [
        (4, "cell_count", '["only","three","cells"]')]
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("encoding, name", [("utf-16", "ual.csv"), ("utf-8-sig", "ual.csv"), ("utf-8", "ual.csv.gz")])
def test_byte_order_marks_utf16_and_gzip(tmp_path, encoding, name):
    root = _case(tmp_path)
    f = _file(root, name, fx.csv_bytes(fx.SUAL_HEADER, fx.session(2), encoding=encoding))
    assert _intake(root, f) == 0
    (e,) = _entries(root)
    assert e["records_parsed"] == 2
    assert e["encoding_basis"] == ("default" if encoding == "utf-8" else "byte_order_mark")
    assert main(["verify", str(root)]) == 0


# ----- identity observations -------------------------------------------------------------------------------------

def test_identity_observations_keep_actor_entries_apart_and_read_userkey_as_a_puid_only_where_documented(tmp_path):
    root = _case(tmp_path)
    actor = [{"ID": "admin@contoso.example", "Type": 5}, {"ID": "Microsoft Office 365 Portal", "Type": 1},
             {"ID": "10032000AAAA0002", "Type": 3}, {"ID": "ServicePrincipal_x", "Type": 2}, {"ID": "c", "Type": 0}]
    rows = [fx.sual_row(fx.audit_data(0), 1, 3), fx.sual_row(fx.aad_record(1, actor, [{"ID": "bo@contoso.example",
                                                                                         "Type": "UPN"}]), 2, 3),
            fx.sual_row(fx.sts_record(2, "sess-15"), 3, 3)]
    f = _file(root, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, rows))
    assert _intake(root, f) == 0
    (e,) = _entries(root)
    assert e["identity_entries_not_read"] == 2      # the Other and Claim entries
    obs = _q(root, "SELECT r.ordinal, o.field, o.subject, o.key_type, o.role FROM m365_identity_obs o JOIN m365_ual r "
                   "USING (record_id) ORDER BY 1, 2, 3")
    assert (2, "user_key", "user", "puid", "actor") not in obs       # AzureActiveDirectory: UserKey is not a PUID
    assert (1, "user_key", "user", "puid", "actor") in obs           # Exchange: it is
    assert [o for o in obs if o[0] == 2 and o[1] == "actor"] == [
        (2, "actor", "actor[0]", "upn", "actor"), (2, "actor", "actor[1]", "display_name", "actor"),
        (2, "actor", "actor[2]", "puid", "actor")]
    assert (2, "target", "target[0]", "upn", "target") in obs
    assert (1, "client_app_id", "client_app", "app_id", "client_app") in obs
    assert _q(root, "SELECT session_id, session_basis, app_id FROM m365_ual WHERE ordinal = 3") == [
        ("sess-15", "DeviceProperties.SessionId", "4765445b-32c6-49b0-83e6-1d93765276ca")]
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        res = identity.resolve(con)
    finally:
        con.close()
    assert res.evaluable
    admin = res.cluster_of("upn", "admin@contoso.example")
    assert admin is not None and not admin.ambiguous
    rid = _q(root, "SELECT record_id FROM m365_ual WHERE ordinal = 2")[0][0]
    # the user and the application named in one Actor list are two subjects, never one principal
    initiators = res.actor_subset("m365_ual", rid)["initiator"]
    portal = res.cluster_of("display_name", "Microsoft Office 365 Portal")
    assert len(initiators) == 3 and portal.cluster_id in initiators and portal is not admin


# ----- copies and the unique view --------------------------------------------------------------------------------

def test_every_copy_is_stored_and_the_view_keeps_the_earliest(tmp_path):
    root = _case(tmp_path)
    a = _file(root, "a.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(3)))
    over = [fx.sual_row(fx.audit_data(k), k, 3) for k in (1, 2, 4)]   # records 1 and 2 again, and 4
    bad = [fx.sual_row(None, 1, 2, text="{x"), fx.sual_row(None, 2, 2, text="{x")]
    b = _file(root, "b.csv", fx.csv_bytes(fx.SUAL_HEADER, over))
    c = _file(root, "c.csv", fx.csv_bytes(fx.SUAL_HEADER, bad))
    for f in (a, b, c):
        assert _intake(root, f) in (0, 1)
    assert _q(root, "SELECT count(*) FROM m365_ual") == [(8,)]
    view = _q(root, "SELECT evidence_id, ordinal, ual_id, copies FROM m365_ual_unique ORDER BY evidence_id, ordinal")
    assert view == [(1, 1, fx.record_id_of(0), 1), (1, 2, fx.record_id_of(1), 2), (1, 3, fx.record_id_of(2), 2),
                    (2, 3, fx.record_id_of(4), 1), (3, 1, None, 1), (3, 2, None, 1)]
    # the copy kept is the earliest in evidence order
    assert [r[:2] for r in view if r[2] == fx.record_id_of(2)] == [(1, 3)]
    assert _q(root, "SELECT count(*) FROM m365_ual WHERE ual_id = ?", [fx.record_id_of(2)]) == [(2,)]
    assert main(["verify", str(root)]) == 0


# ----- verify and show ---------------------------------------------------------------------------------------------

def test_verify_finds_a_changed_row_and_a_changed_column(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(3)))
    assert _intake(root, f) == 0
    db = Case.open(root).db_path
    con = duckdb.connect(str(db))
    try:
        con.execute("UPDATE m365_ual SET operation = 'Other' WHERE ordinal = 2")
        con.execute("DELETE FROM m365_identity_obs WHERE field = 'user_key'")
    finally:
        con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    out = capsys.readouterr().out
    assert "1 m365_ual row(s) fail the check of columns" in out
    assert "m365_identity_obs rows" in out


def test_show_finds_a_ual_record(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(2)))
    assert _intake(root, f) == 0
    rid = _q(root, "SELECT record_id FROM m365_ual WHERE ordinal = 2")[0][0]
    capsys.readouterr()
    assert main(["show", str(root), rid[:16]]) == 0
    out = capsys.readouterr().out
    assert rid in out and fx.record_id_of(1) in out


def test_the_incident_window_reads_a_ual_entry(tmp_path):
    from valkyrie_ir import coverage as cv
    root = _case(tmp_path)
    f = _file(root, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(2)))
    assert _intake(root, f, "--requested-start", "2026-10-01T00:00:00Z", "--requested-end",
                   "2026-10-02T00:00:00Z") == 0
    w = cv.case_window(json.loads((root / "case.json").read_text(encoding="utf-8")))
    assert (cv.iso(w.start), cv.iso(w.end)) == ("2026-10-01T00:00:00Z", "2026-10-20T00:00:00Z")
    assert (w.start_basis, w.end_basis) == ("earliest_requested_start", "latest_collected_utc")


def test_a_case_whose_path_holds_glob_characters(tmp_path):
    root = tmp_path / "cases [1]*" / "case"
    assert main(["case", "init", str(root)]) == 0
    f = _file(root, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(2)))
    assert _intake(root, f) == 0
    assert _entries(root)[0]["records_parsed"] == 2 and main(["verify", str(root)]) == 0


def test_verify_finds_a_changed_observation_and_a_changed_reject(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(2)) + b'"short"\r\n')
    assert _intake(root, f) == 1
    con = duckdb.connect(str(Case.open(root).db_path))
    try:
        con.execute("UPDATE m365_identity_obs SET key_raw = 'mallory@contoso.example' WHERE field = 'user_id' "
                    "AND record_id = (SELECT min(record_id) FROM m365_identity_obs)")
        con.execute("UPDATE m365_reject SET line = 9")
    finally:
        con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    out = capsys.readouterr().out
    assert "the m365_identity_obs rows are not the observations the stored records give" in out
    assert "rows are not the rows the file gives when read again" in out


def test_a_value_inside_a_list_of_several_contexts_is_ambiguous():
    ad = fx.audit_data(0, AppAccessContext=[{"AADSessionId": "a"}, {"AADSessionId": "b"}])
    d = ual.derive({"AuditData": json.dumps(ad)}, "ual.sual_csv", "r")
    assert d.states["aad_session_id"] == "ambiguous" and d.columns["session_id"] is None
    one = fx.audit_data(0, AppAccessContext=[{"AADSessionId": "a"}])
    assert ual.derive({"AuditData": json.dumps(one)}, "ual.sual_csv", "r").columns["session_id"] == "a"


@pytest.mark.parametrize("workload, key, puid", [
    ("Exchange", "10032000AAAA0001", True), ("SharePoint", "10032000aaaa0001", True),
    ("Exchange", "NT AUTHORITY\\SYSTEM (Microsoft.Exchange.ServiceHost)", False),
    ("SharePoint", "i:0h.f|membership|10032000aaaa0001@live.com", False),
    ("Exchange", "S-1-5-21-1-2-3-500", False), ("AzureActiveDirectory", "10032000AAAA0001", False),
])
def test_userkey_is_read_as_a_puid_only_in_its_form_and_documented_workloads(workload, key, puid):
    d = ual.derive({"AuditData": json.dumps(fx.audit_data(0, Workload=workload, UserKey=key))}, "ual.sual_csv", "r")
    assert any(o.key_type == "puid" for o in d.observations) is puid
    assert d.user_key_not_read is (not puid)


def test_auditdata_with_an_unpaired_surrogate_escape_is_stored_as_unparseable(tmp_path):
    """Python's json reads the escape as a lone surrogate, which no UTF-8 store can hold: the record is unparseable,
    stored and counted; an escaped NUL is a character and is kept."""
    root = _case(tmp_path)
    bs = chr(0x5C)
    rows = fx.session(3)
    rows[1]["AuditData"] = rows[1]["AuditData"].replace('"Operation":"MailItemsAccessed"',
                                                        '"Operation":"x' + bs + 'ud83d"')
    rows[2]["AuditData"] = rows[2]["AuditData"].replace('"Operation":"MailItemsAccessed"',
                                                        '"Operation":"x' + bs + 'u0000y"')
    f = _file(root, "s.csv", fx.csv_bytes(fx.SUAL_HEADER, rows))
    assert _intake(root, f) == 1
    assert _q(root, "SELECT ordinal, audit_data_state, operation FROM m365_ual ORDER BY 1") == [
        (1, "populated", "MailItemsAccessed"), (2, "unparseable", None), (3, "populated", "x" + chr(0) + "y")]
    assert main(["verify", str(root)]) == 0


def test_the_requested_window_of_a_ual_entry_can_be_annotated(tmp_path):
    root = _case(tmp_path)
    f = _file(root, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(2)))
    assert _intake(root, f) == 0
    assert main(["evidence", "annotate", str(root), "1", "--requested-start", "2026-10-01T00:00:00Z",
                 "--requested-end", "2026-10-02T00:00:00Z"]) == 0
    (e,) = _entries(root)
    assert (e["requested_start"], e["requested_end"]) == ("2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z")
    assert main(["verify", str(root)]) == 0
