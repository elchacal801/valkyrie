"""``intake --source entra-signins`` and ``--source entra-audit``: the Graph signIns and directoryAudits lists in v1.0
and beta, their API version, the Prefer-header rule, field states, time model, identity observations, the paging
check and its defect fixtures, tables, verify and show. Fixtures: synthetic and schema-derived, built by
tests/m365_entra_fixtures.py (its docstring names the pages and the $metadata commit); none is a capture."""

import gzip
import json
from pathlib import Path

import duckdb
import pytest

from tests import m365_entra_fixtures as fx
from valkyrie_ir import case as case_mod
from valkyrie_ir import registry, store
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import entra, graph, pack


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _file(root: Path, name: str, data: bytes) -> Path:
    p = root / "evidence" / name
    p.write_bytes(gzip.compress(data) if name.endswith(".gz") else data)
    p.chmod(0o444)
    return p


def _intake(root, path, source="entra-signins", *extra):
    return main(["intake", str(root), str(path), "--source", source, "--collected-utc", "2026-10-20T00:00:00Z",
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

@pytest.mark.parametrize("name, table, shapes", [
    ("entra-signins", "m365_signin", ("signin.graph_v1", "signin.graph_beta")),
    ("entra-audit", "m365_dir_audit", ("diraudit.graph_v1", "diraudit.graph_beta")),
])
def test_the_entra_source_types_are_registered_in_the_m365_pack(name, table, shapes):
    s = registry.source_type(name)
    assert s is not None and s.pack == "m365" and s.store_schema == 3 and s.shapes == shapes == entra.SHAPES[name]
    assert registry.tables_written(name) == (table, "m365_reject", "m365_field_stats", "m365_identity_obs")
    assert table in store.all_tables() and registry.problems() == []
    assert case_mod.min_reader_needed({"evidence": [{"source_type": name, "role": "parsed"}]}) == "0.3.0"
    assert registry.m365_source_names()[:3] == ("m365-ual", "entra-signins", "entra-audit")


# ----- sign-ins -----------------------------------------------------------------------------------------------

def test_a_v1_sign_in_list_is_read_verified_and_shown(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "si.json", fx.body_bytes(fx.body([fx.signin_v1(i) for i in range(3)])))
    assert _intake(root, f, "entra-signins", "--request", fx.request(), "--prefer-header", "yes") == 0
    io = capsys.readouterr()
    out = io.out
    # the file's own @odata.context is the basis, and the request line is the analyst's statement
    assert "shape signin.graph_v1 (schema-derived), API version v1.0 (odata_context)" in out
    assert "the request line is stated by analyst, not reproduced (--request)" in io.err
    assert "cap state not_capped" in out
    (e,) = _entries(root)
    assert e["shape"] == "signin.graph_v1" and e["api_version"] == "v1.0" and e["store_schema"] == 3
    assert e["records_parsed"] == 3 and e["records_rejected"] == 0 and e["response_bodies"] == 1
    assert e["observed_first_utc"] == "2026-10-01T08:00:00Z" and e["observed_last_utc"] == "2026-10-01T08:02:00Z"
    assert e["graph_hosts"] == ["graph.microsoft.com"] and e["layout"] == "body"
    assert e["tenant_ids"] == [] and e["home_tenant_ids"] == [] and e["signin_kinds"] == {"not_established": 3}
    assert e["filter_scope"] == {"request_filter": None} and e["request_first_page"] is True
    assert e["qualifiers"] == ["stated_by_analyst"] and e["collector_basis"] == "recognized"
    # beta-only properties cannot be in a v1.0 record: not_in_schema, never empty
    assert e["field_states"]["session_id"] == {"not_in_schema": 3}
    assert e["field_states"]["unique_token_identifier"] == {"not_in_schema": 3}
    # a v1.0 key the v1.0 $metadata declares but the page does not list: in the schema, so missing is not_in_export
    assert e["field_states"]["home_tenant_id"] == {"not_in_export": 3}
    assert e["field_states"]["device_id"] == {"empty": 3}
    assert e["field_states"]["risk_detail"] == {"populated": 3}   # --prefer-header yes
    row = _q(root, "SELECT ordinal, line, page, page_index, signin_id, signin_kind, ts_utc, ts_role, ts_basis, "
                   "ts_precision, user_object_id, upn_raw, app_id, resource_id, ip, status_code, ca_status, "
                   "is_interactive, session_id FROM m365_signin WHERE ordinal = 2")[0]
    assert row[:4] == (2, 1, 1, 2) and row[4] == fx.guid(1, 1) and row[5] == "not_established"
    assert str(row[6]) == "2026-10-01 08:01:00" and row[7:10] == ("occurred", "offset_in_value", "s")
    assert row[10:] == (fx.guid(7, 2), "jo@contoso.example", "de8bc8b5-d9f9-48b1-a8ad-b748da725064",
                        "00000003-0000-0000-c000-000000000000", "192.0.2.10", 0, "notApplied", "true", None)
    obs = _q(root, "SELECT field, key_type, role, subject FROM m365_identity_obs WHERE record_table = 'm365_signin' "
                   "AND record_id = (SELECT record_id FROM m365_signin WHERE ordinal = 1) ORDER BY field")
    assert obs == [("app_id", "app_id", "client_app", "client_app"), ("resource_id", "app_id", "resource", "resource"),
                   ("user_display_name", "display_name", "actor", "user"), ("user_id", "object_id", "actor", "user"),
                   ("user_principal_name", "upn", "actor", "user")]
    assert e["identity_observations"] == 15
    capsys.readouterr()
    assert main(["verify", str(root)]) == 0
    rid = _q(root, "SELECT record_id FROM m365_signin WHERE ordinal = 3")[0][0]
    assert main(["show", str(root), rid[:16]]) == 0
    assert fx.guid(2, 1) in capsys.readouterr().out


def test_a_beta_list_gives_the_sign_in_kind_and_its_beta_fields(tmp_path, capsys):
    root = _case(tmp_path)
    recs = [fx.signin_beta(0), fx.signin_beta(1, signInEventTypes=["nonInteractiveUser"]),
            fx.signin_beta(2, signInEventTypes=["servicePrincipal"]),
            fx.signin_beta(3, signInEventTypes=["managedIdentity"]),
            fx.signin_beta(4, signInEventTypes=[]), fx.signin_beta(5, signInEventTypes=["interactiveUser",
                                                                                        "nonInteractiveUser"])]
    f = _file(root, "si.json", fx.body_bytes(fx.body(recs, version="beta")))
    assert _intake(root, f, "entra-signins", "--prefer-header", "yes") == 1   # paging not evaluable
    (e,) = _entries(root)
    assert e["shape"] == "signin.graph_beta" and e["api_version_basis"] == "odata_context"
    assert e["signin_kinds"] == {"interactive": 1, "managed_identity": 1, "non_interactive": 1, "not_established": 2,
                                 "service_principal": 1}
    assert e["home_tenant_ids"] == e["resource_tenant_ids"] == [fx.TENANT] and e["tenant_ids"] == []
    assert e["default_interactive_only"] == "unknown"
    assert e["field_states"]["session_id"] == {"populated": 6}
    row = _q(root, "SELECT session_id, unique_token_id, incoming_token_type, authentication_protocol, user_agent, "
                   "home_tenant_id FROM m365_signin WHERE ordinal = 1")[0]
    assert row == (fx.guid(0, 4), "dGVzdHRva2Vu0000", "none", "none", "Mozilla/5.0 (Example)", fx.TENANT)


def test_the_api_version_is_told_by_a_beta_only_key_when_nothing_else_tells_it(tmp_path):
    root = _case(tmp_path)
    f = _file(root, "si.json", fx.body_bytes(fx.body([fx.signin_beta(0)], version=None)))
    assert _intake(root, f) == 1
    (e,) = _entries(root)
    assert e["shape"] == "signin.graph_beta" and e["api_version_basis"] == "key_set"
    assert "a body without @odata.context may not be the response body as received" in e["cap_basis"]


@pytest.mark.parametrize("data, extra, words", [
    (fx.body_bytes(fx.body([fx.signin_v1(0)], version=None)), (), "the API version cannot be told"),
    (fx.body_bytes(fx.body([fx.signin_beta(0)], version="v1.0")), (), "the API version is not one reading"),
    (fx.body_bytes(fx.body([fx.signin_v1(0)], version="v1.0")), ("--request", fx.request("beta")),
     "the API version is not one reading"),
    (fx.body_bytes(fx.body([fx.signin_v1(0)], version="v1.0")), ("--shape", "signin.graph_beta"),
     "the API version is not one reading"),
    (fx.body_bytes(fx.body([fx.signin_v1(0)], resource="directoryAudits")), (), "names another resource"),
    (fx.body_bytes(fx.body([fx.signin_v1(0)])), ("--request", fx.request("v1.0", "directoryAudits")),
     "names the resource"),
    (json.dumps([fx.signin_v1(0)]).encode(), (), "a JSON array, not a Graph response body"),
    (json.dumps({"error": {"code": "x"}}).encode(), (), "no value array"),
    (json.dumps({"value": [], "error": 1}).encode(), (), "key(s) other than value"),
    (json.dumps({"value": {}}).encode(), (), "value is not an array"),
    (b'{"value": [1, 2', (), "line 1 column"),
    (b'Date (UTC),Request ID,User\r\n', (), "signin.portal_csv"),
    (fx.lines_bytes([fx.body([fx.signin_v1(0)])]) + b'{"value": [\n', (), "does not parse as JSON"),
    (b'', (), "no JSON value"),
])
def test_a_file_that_is_not_a_graph_list_is_refused_and_nothing_changes(tmp_path, capsys, data, extra, words):
    root = _case(tmp_path)
    f = _file(root, "x.json", data)
    before = (root / "case.json").read_bytes()
    assert _intake(root, f, "entra-signins", *extra) == 3
    assert words in capsys.readouterr().err
    assert (root / "case.json").read_bytes() == before


def test_a_stated_shape_tells_the_version_and_is_recorded_as_stated(tmp_path):
    root = _case(tmp_path)
    f = _file(root, "si.json", fx.body_bytes(fx.body([fx.signin_v1(0)], version=None)))
    assert _intake(root, f, "entra-signins", "--shape", "signin.graph_v1") == 1
    (e,) = _entries(root)
    assert e["shape"] == "signin.graph_v1" and e["collector_basis"] == "stated by analyst, not reproduced"
    assert e["api_version_basis"] == "stated"
    assert "stated_by_analyst" in e["qualifiers"]


@pytest.mark.parametrize("argv, words", [
    (["--shape", "signin.portal_csv"], "no parser in this version reads that shape"),
    (["--shape", "diraudit.graph_v1"], "no parser in this version reads that shape for --source entra-signins"),
    (["--high-completeness", "yes"], "--high-completeness does not apply to --source entra-signins"),
    (["--map", "a=b"], "--map does not apply"),
    (["--request", "POST https://graph.microsoft.com/v1.0/auditLogs/signIns"], "give 'GET URL'"),
    (["--request", "GET https://graph.microsoft.com/v2/auditLogs/signIns"], "does not start with /v1.0/ or /beta/"),
    (["--records-key", "value"], "--records-key does not apply"),
    (["--allow-other-tenant", " "], "--allow-other-tenant: a reason"),
])
def test_options_that_do_not_fit_an_entra_file_are_refused(tmp_path, capsys, argv, words):
    root = _case(tmp_path)
    f = _file(root, "si.json", fx.body_bytes(fx.body([fx.signin_v1(0)])))
    assert _intake(root, f, "entra-signins", *argv) == 3
    assert words in capsys.readouterr().err and _entries(root) == []


@pytest.mark.parametrize("argv, words", [
    (["--prefer-header", "yes"], "--prefer-header does not apply to --source m365-ual"),
    (["--request", "GET /v1.0/auditLogs/signIns"], "--request does not apply to --source m365-ual"),
])
def test_the_graph_options_are_refused_for_the_ual(tmp_path, capsys, argv, words):
    root = _case(tmp_path)
    f = _file(root, "ual.csv", b'"AuditData","ResultIndex","ResultCount"\r\n')
    assert _intake(root, f, "m365-ual", *argv) == 3
    assert words in capsys.readouterr().err


def test_a_request_line_names_one_file(tmp_path, capsys):
    root = _case(tmp_path)
    a = _file(root, "a.json", fx.body_bytes(fx.body([fx.signin_v1(0)])))
    b = _file(root, "b.json", fx.body_bytes(fx.body([fx.signin_v1(1)])))
    assert main(["intake", str(root), str(a), str(b), "--source", "entra-signins", "--request", fx.request()]) == 3
    assert "intake such files one at a time" in capsys.readouterr().err


# ----- the Prefer header ----------------------------------------------------------------------------------------

def test_without_the_prefer_header_evolvable_enums_are_masked_not_read(tmp_path, capsys):
    root = _case(tmp_path)
    recs = [fx.signin_beta(0, authenticationProtocol="unknownFutureValue"),
            fx.signin_beta(1, authenticationProtocol="deviceCode", riskDetail="hidden"),
            fx.signin_beta(2, authenticationProtocol="none", incomingTokenType=None)]
    f = _file(root, "si.json", fx.body_bytes(fx.body(recs, version="beta")))
    assert _intake(root, f, "entra-signins", "--request", fx.request("beta")) == 1
    err = capsys.readouterr().err
    assert "field state enum_mask_possible" in err and "authentication_protocol 3" in err
    (e,) = _entries(root)
    assert e["prefer_unknown_enums"] == "unknown" and e["prefer_unknown_enums_basis"] == "not stated"
    fs = e["field_states"]
    for f_ in ("authentication_protocol", "incoming_token_type", "cross_tenant_access_type", "token_issuer_type",
               "risk_detail"):
        assert fs[f_] == {"enum_mask_possible": 3}, f_
    assert fs["risk_state"] == {"populated": 3}   # no member of riskState needs the header
    # the value is kept as written
    assert _q(root, "SELECT authentication_protocol FROM m365_signin ORDER BY ordinal") == [
        ("unknownFutureValue",), ("deviceCode",), ("none",)]


def test_the_v1_risk_detail_is_an_evolvable_enum_too(tmp_path):
    root = _case(tmp_path)
    f = _file(root, "si.json", fx.body_bytes(fx.body([fx.signin_v1(0)])))
    assert _intake(root, f, "entra-signins", "--prefer-header", "no", "--request", fx.request()) == 1
    (e,) = _entries(root)
    assert e["field_states"]["risk_detail"] == {"enum_mask_possible": 1}
    assert e["field_states"]["conditional_access_status"] == {"populated": 1}


def test_with_the_prefer_header_the_sentinel_is_a_placeholder(tmp_path):
    root = _case(tmp_path)
    recs = [fx.signin_beta(0, authenticationProtocol="unknownFutureValue", tokenIssuerType="UnknownFutureValue"),
            fx.signin_beta(1, authenticationProtocol="prtGrant")]
    f = _file(root, "si.json", fx.body_bytes(fx.body(recs, version="beta")))
    assert _intake(root, f, "entra-signins", "--prefer-header", "yes", "--request", fx.request("beta")) == 0
    (e,) = _entries(root)
    assert e["field_states"]["authentication_protocol"] == {"vendor_placeholder": 1, "populated": 1}
    assert e["field_states"]["token_issuer_type"] == {"vendor_placeholder": 1, "populated": 1}
    assert e["enum_members_needing_header"] == 0


def test_a_member_only_the_header_returns_is_read_and_contradicts_no(tmp_path, capsys):
    root = _case(tmp_path)
    recs = [fx.signin_beta(0, authenticationProtocol="prtGrant"),
            fx.signin_beta(1, incomingTokenType="primaryRefreshToken,refreshToken"),   # a flags value
            fx.signin_beta(2)]
    f = _file(root, "si.json", fx.body_bytes(fx.body(recs, version="beta")))
    assert _intake(root, f, "entra-signins", "--prefer-header", "no", "--request", fx.request("beta")) == 1
    err = capsys.readouterr().err
    assert "--prefer-header no was stated, but 2 record(s) hold a member returned only with the header" in err
    (e,) = _entries(root)
    assert e["enum_members_needing_header"] == 2
    assert e["field_states"]["authentication_protocol"] == {"populated": 1, "enum_mask_possible": 2}
    assert e["field_states"]["incoming_token_type"] == {"populated": 1, "enum_mask_possible": 2}


def test_the_knowledge_file_drives_the_mask():
    assert set(entra.evolvable("beta", "signIn")) == {"authenticationProtocol", "crossTenantAccessType",
                                                      "incomingTokenType", "riskDetail", "tokenIssuerType"}
    assert set(entra.evolvable("v1.0", "signIn")) == {"riskDetail"}
    assert entra.evolvable("v1.0", "directoryAudit") == {}
    assert "UnknownFutureValue" in entra.placeholders()


# ----- the paging check and its defect fixtures ---------------------------------------------------------------

def _cap(root, data, *extra, source="entra-signins"):
    f = _file(root, "p.json", data)
    _intake(root, f, source, *extra)
    (e,) = _entries(root)
    return e


def test_a_body_that_holds_a_next_link_is_capped(tmp_path, capsys):
    root = _case(tmp_path)
    e = _cap(root, fx.body_bytes(fx.body([fx.signin_v1(0)], next_link=True)), "--request", fx.request())
    assert e["cap_state"] == "capped" and "graph.next-link" in e["cap_basis"][0]
    assert e["cap"]["sources"] == ["graph.next-link", "graph.final-page"]
    assert "is capped" in capsys.readouterr().err


def test_the_last_of_several_bodies_with_a_next_link_is_capped(tmp_path):
    root = _case(tmp_path)
    data = fx.lines_bytes([fx.body([fx.signin_v1(0)], next_link=True), fx.body([fx.signin_v1(1)], next_link=True)])
    e = _cap(root, data, "--request", fx.request())
    assert e["cap_state"] == "capped" and e["response_bodies"] == 2 and e["layout"] == "json_lines"
    assert e["records_parsed"] == 2 and e["cap_parts"] == [1, 1]
    assert _q(root, "SELECT line, page, page_index FROM m365_signin ORDER BY ordinal") == [(1, 1, 1), (2, 2, 1)]


@pytest.mark.parametrize("data, extra, words", [
    (fx.lines_bytes([fx.body([fx.signin_v1(0)], next_link=True), fx.body([fx.signin_v1(1)])]),
     ("--request", fx.request()), "the file holds 2 response bodies"),
    (fx.body_bytes(fx.body([fx.signin_v1(0)])), (), "no request line is recorded"),
    (fx.body_bytes(fx.body([fx.signin_v1(0)])), ("--request", fx.request(query="?$skiptoken=abc")),
     "a later page of its list"),
    (fx.body_bytes(fx.body([fx.signin_v1(0)])), ("--request", fx.request(), "--part-of", "pull 1"),
     "part of a larger export"),
    (fx.body_bytes(fx.body([fx.signin_v1(0)], version=None)), ("--request", fx.request()),
     "a body without @odata.context"),
])
def test_a_saved_list_whose_completeness_cannot_be_shown_is_not_evaluable(tmp_path, data, extra, words):
    root = _case(tmp_path)
    e = _cap(root, data, *extra)
    assert e["cap_state"] == "not_evaluable" and "cap_not_evaluable" in e["qualifiers"]
    assert any(words in b for b in e["cap_basis"])


def test_one_first_page_without_a_next_link_is_not_capped(tmp_path):
    root = _case(tmp_path)
    e = _cap(root, fx.body_bytes(fx.body([fx.signin_v1(0)])), "--request",
             fx.request(query="?$filter=createdDateTime ge 2026-10-01T00:00:00Z"))
    assert e["cap_state"] == "not_capped" and "graph.final-page" in e["cap_basis"][0]
    assert e["filter_scope"] == {"request_filter": "createdDateTime ge 2026-10-01T00:00:00Z"}
    assert e["filter_scope_basis"] == "--request" and "filter_unrecorded" not in e["qualifiers"]
    assert "stated_by_analyst" in e["qualifiers"]


def test_an_empty_list_is_read_and_reported(tmp_path, capsys):
    root = _case(tmp_path)
    e = _cap(root, fx.body_bytes(fx.body([])), "--request", fx.request())
    assert e["records_parsed"] == 0 and e["cap_state"] == "not_capped"
    assert "holds no records" in capsys.readouterr().err


def test_the_paging_decision_is_pure():
    pages = [graph.Page(1, 1, [{}], context=fx.context("v1.0", "signIns"))]
    req = graph.parse_request(fx.request())
    assert graph.decide(pages, request=req, part_of=None)["cap_state"] == "not_capped"
    pages[0].next_link = True
    assert graph.decide(pages, request=req, part_of="x")["cap_state"] == "capped"   # a signal wins over --part-of
    assert graph.parse_request("https://graph.microsoft.us/beta/auditLogs/signIns?$top=10").host == "graph.microsoft.us"
    assert graph.parse_context(fx.context("beta", "signIns") + "(id,createdDateTime)").projection is True


def test_a_beta_list_without_a_kind_filter_returns_interactive_sign_ins_only(tmp_path, capsys):
    root = _case(tmp_path)
    e = _cap(root, fx.body_bytes(fx.body([fx.signin_beta(0)], version="beta")), "--request",
             fx.request("beta"), "--prefer-header", "yes")
    assert e["default_interactive_only"] == "yes"
    assert "returns interactive sign-ins only" in capsys.readouterr().err
    root2 = _case(tmp_path / "b")
    q = "?$filter=signInEventTypes/any(t: t eq 'nonInteractiveUser')"
    e = _cap(root2, fx.body_bytes(fx.body([fx.signin_beta(0)], version="beta")), "--request",
             fx.request("beta", query=q), "--prefer-header", "yes")
    assert e["default_interactive_only"] == "no"


# ----- records that are not records, and the time model -------------------------------------------------------

def test_an_element_that_is_not_an_object_is_rejected_and_counted(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "si.json", fx.lines_bytes([fx.body([fx.signin_v1(0), 7, "x"]), fx.body([None])]))
    assert _intake(root, f, "entra-signins", "--request", fx.request()) == 1
    (e,) = _entries(root)
    assert e["records_parsed"] == 1 and e["records_rejected"] == 3
    assert _q(root, "SELECT ordinal, line, part, error_type, error_message, CAST(raw AS VARCHAR) FROM m365_reject "
                    "ORDER BY ordinal") == [
        (1, 1, 1, "not_object", "element 2 of the value array of response body 1 is not a JSON object", "7"),
        (2, 1, 1, "not_object", "element 3 of the value array of response body 1 is not a JSON object", '"x"'),
        (3, 2, 2, "not_object", "element 1 of the value array of response body 2 is not a JSON object", "null")]
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("value, utc, precision, basis", [
    ("2026-10-01T08:00:00Z", "2026-10-01 08:00:00", "s", "offset_in_value"),
    ("2026-10-01T08:00:00.123Z", "2026-10-01 08:00:00.123000", "ms", "offset_in_value"),
    ("2026-10-01T10:00:00+02:00", "2026-10-01 08:00:00", "s", "offset_in_value"),
    ("2026-10-01T08:00:00", "2026-10-01 08:00:00", "s", "utc_by_schema"),
])
def test_created_date_time_is_an_occurred_time(value, utc, precision, basis):
    t = entra.parse_time(value)
    assert str(t["ts_utc"]) == utc and t["ts_precision"] == precision and t["ts_basis"] == basis
    assert t["ts_role"] == "occurred"


def test_a_time_that_does_not_parse_is_unparseable_and_a_bad_ip_too():
    shape = entra.SHAPES_BY_NAME["signin.graph_v1"]
    d = entra.derive(fx.signin_v1(0, createdDateTime="1 October", ipAddress="not an ip",
                                  status={"errorCode": "x"}), shape, "r")
    assert d.states["created_date_time"] == "unparseable" and d.columns["ts_utc"] is None
    assert d.states["ip_address"] == "unparseable" and d.columns["ip"] is None
    assert d.states["status_error_code"] == "unparseable" and d.columns["status_code"] is None
    d = entra.derive(fx.signin_v1(0, ipAddress="2001:DB8::1"), shape, "r")
    assert d.columns["ip"] == "2001:db8::1" and d.columns["ip_raw"] == "2001:DB8::1"


def test_keys_neither_schema_lists_are_kept_and_counted(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "si.json", fx.body_bytes(fx.body([fx.signin_v1(0, newProperty=1, **{"@odata.type": "x"})])))
    assert _intake(root, f, "entra-signins", "--prefer-header", "yes", "--request", fx.request()) == 0
    (e,) = _entries(root)
    assert e["keys_not_in_schema"] == ["newProperty"] and e["keys_not_in_schema_count"] == 1
    assert "newProperty" in capsys.readouterr().err
    raw = json.loads(_q(root, "SELECT CAST(raw AS VARCHAR) FROM m365_signin")[0][0])
    assert raw["newProperty"] == 1


@pytest.mark.parametrize("name, encode", [
    ("si.json.gz", lambda b: b),
    ("si16.json", lambda b: b"\xff\xfe" + b.decode("utf-8").encode("utf-16-le")),
    ("si8.json", lambda b: b"\xef\xbb\xbf" + b),
])
def test_gzip_and_byte_order_marks(tmp_path, name, encode):
    root = _case(tmp_path)
    f = _file(root, name, encode(fx.body_bytes(fx.body([fx.signin_v1(0)]))))
    assert _intake(root, f, "entra-signins", "--prefer-header", "yes", "--request", fx.request()) == 0
    assert _entries(root)[0]["records_parsed"] == 1
    assert main(["verify", str(root)]) == 0


# ----- directory audits -----------------------------------------------------------------------------------------

def test_a_directory_audit_list_is_read_with_its_initiator_and_targets(tmp_path, capsys):
    root = _case(tmp_path)
    app_rec = fx.audit_v1(1, initiatedBy={"user": None, "app": {"appId": guid_app(), "displayName": "Sync App",
                                                                 "servicePrincipalId": fx.guid(3, 8),
                                                                 "servicePrincipalName": None}},
                          targetResources=[{"id": fx.guid(4, 9), "type": "Group", "displayName": "Admins"},
                                           {"id": fx.guid(5, 9), "type": "ServicePrincipal"},
                                           {"id": "Policy_1", "type": "Policy"}])
    f = _file(root, "da.json", fx.body_bytes(fx.body([fx.audit_v1(0), app_rec], resource="directoryAudits")))
    assert _intake(root, f, "entra-audit", "--request", fx.request(resource="directoryAudits")) == 0
    (e,) = _entries(root)
    assert e["shape"] == "diraudit.graph_v1" and e["records_parsed"] == 2 and e["cap_state"] == "not_capped"
    assert e["field_states"]["user_agent"] == {"not_in_schema": 2}
    assert e["field_states"]["initiator_user_id"] == {"populated": 1, "null": 1}
    assert e["field_states"]["initiator_app_id"] == {"null": 1, "populated": 1}
    assert e["identity_entries_not_read"] == 1   # the Policy target
    row = _q(root, "SELECT audit_id, ts_utc, ts_role, category, activity, operation_type, result, "
                   "logged_by_service, CAST(initiated_by AS VARCHAR) FROM m365_dir_audit WHERE ordinal = 1")[0]
    assert row[0] == f"Directory_{fx.guid(0, 5)}" and str(row[1]) == "2026-10-01 08:00:00" and row[2] == "occurred"
    assert row[3:8] == ("UserManagement", "Update user", "Update", "success", "Core Directory")
    assert json.loads(row[8])["user"]["userPrincipalName"] == "admin@contoso.example"
    obs = _q(root, "SELECT d.ordinal, o.field, o.key_type, o.role, o.subject FROM m365_identity_obs o JOIN "
                   "m365_dir_audit d ON d.record_id = o.record_id ORDER BY d.ordinal, o.subject, o.field, o.key_type")
    assert obs == [
        (1, "initiator_upn", "upn", "actor", "initiator_user"),
        (1, "initiator_user_id", "object_id", "actor", "initiator_user"),
        (1, "target_resources", "object_id", "target", "target_resources[0]"),
        (1, "target_resources", "upn", "target", "target_resources[0]"),
        (2, "initiator_app_id", "app_id", "actor", "initiator_app"),
        (2, "initiator_app_name", "display_name", "actor", "initiator_app"),
        (2, "initiator_sp_id", "sp_object_id", "actor", "initiator_app"),
        (2, "target_resources", "object_id", "target", "target_resources[0]"),
        (2, "target_resources", "sp_object_id", "target", "target_resources[1]")]
    capsys.readouterr()
    assert main(["verify", str(root)]) == 0


def guid_app() -> str:
    return "11111111-2222-4333-8444-555555555555"


def test_a_beta_directory_audit_is_told_by_its_user_agent(tmp_path):
    root = _case(tmp_path)
    f = _file(root, "da.json", fx.body_bytes(fx.body([fx.audit_beta(0)], version=None, resource="directoryAudits")))
    assert _intake(root, f, "entra-audit") == 1
    (e,) = _entries(root)
    assert e["shape"] == "diraudit.graph_beta" and e["api_version_basis"] == "key_set"
    assert _q(root, "SELECT user_agent FROM m365_dir_audit") == [("Mozilla/5.0 (Example)",)]


def test_a_sign_in_list_is_refused_as_directory_audits(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "si.json", fx.body_bytes(fx.body([fx.signin_v1(0)])))
    assert _intake(root, f, "entra-audit") == 3
    assert "names another resource, not auditLogs/directoryAudits" in capsys.readouterr().err


# ----- verify -----------------------------------------------------------------------------------------------------

def test_verify_finds_a_changed_column_a_removed_observation_and_a_changed_reject(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "si.json", fx.body_bytes(fx.body([fx.signin_v1(i) for i in range(3)] + [1])))
    assert _intake(root, f, "entra-signins", "--request", fx.request()) == 1
    con = duckdb.connect(str(Case.open(root).db_path))
    try:
        con.execute("UPDATE m365_signin SET upn_raw = 'other@contoso.example' WHERE ordinal = 2")
        con.execute("DELETE FROM m365_identity_obs WHERE field = 'app_id'")
        con.execute("UPDATE m365_reject SET error_type = 'x'")
    finally:
        con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    out = capsys.readouterr().out
    assert "1 m365_signin row(s) fail the check of columns" in out
    assert "m365_identity_obs rows" in out and "m365_reject row 1 is not an element a value array refuses" in out


def test_verify_finds_rows_in_a_table_the_source_type_never_writes(tmp_path, capsys):
    root = _case(tmp_path)
    f = _file(root, "si.json", fx.body_bytes(fx.body([fx.signin_v1(0)])))
    assert _intake(root, f, "entra-signins", "--request", fx.request(), "--prefer-header", "yes") == 0
    eid = _entries(root)[0]["evidence_id"]
    con = duckdb.connect(str(Case.open(root).db_path))
    try:
        con.execute("INSERT INTO m365_dir_audit (evidence_id, ordinal, record_id, row_sha256) VALUES (?, 1, 'x', 'y')",
                    [eid])
    finally:
        con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    assert "m365_dir_audit row(s) for evidence 1 (entra-signins), whose intake never writes that table" in \
        capsys.readouterr().out


def test_an_earlier_ual_store_takes_the_entra_tables_at_its_next_intake(tmp_path):
    from tests import m365_ual_fixtures as ufx
    root = _case(tmp_path)
    u = _file(root, "ual.csv", ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(2)))
    assert main(["intake", str(root), str(u), "--source", "m365-ual"]) == 0
    con = duckdb.connect(str(Case.open(root).db_path))
    try:   # as a store written before the Entra tables existed
        con.execute("DROP TABLE m365_signin")
        con.execute("DROP TABLE m365_dir_audit")
    finally:
        con.close()
    assert main(["verify", str(root)]) == 0
    f = _file(root, "si.json", fx.body_bytes(fx.body([fx.signin_v1(0)])))
    assert _intake(root, f, "entra-signins", "--request", fx.request(), "--prefer-header", "yes") == 0
    assert main(["verify", str(root)]) == 0
    assert pack.SIGNIN_TABLE in {r[0] for r in _q(root, "SELECT table_name FROM information_schema.tables")}
