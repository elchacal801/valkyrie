"""--source m365-snapshot (valkyrie_ir.m365.snapshot and its intake): the coverage-input snapshot kinds of design
section 6.8 (Q2), each read from one saved Graph response with its request line or one cmdlet output with its command
line; completeness per kind, the tenant check, field states, identity observations, verify, show and inspect.

Fixtures: SCHEMA-DERIVED (tests/m365_snapshot_fixtures.py says from which pages), never captures.
"""

import json

import duckdb
import pytest

from tests import m365_snapshot_fixtures as fx
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main


def _case(tmp_path):
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _file(root, name: str, data: bytes):
    p = root / "evidence" / name
    p.write_bytes(data)
    p.chmod(0o444)
    return p


def _intake(root, p, *args, collected="2026-11-02T10:00:00Z"):
    extra = ["--collected-utc", collected] if collected else []
    return main(["intake", str(root), str(p), "--source", "m365-snapshot", *extra, *args])


def _entries(root):
    return json.loads((root / "case.json").read_text())["evidence"]


def _rows(root, sql, *params):
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        return con.execute(sql, list(params)).fetchall()
    finally:
        con.close()


# ----- the Graph kinds ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("resource,values,kind,n", [
    ("subscribedSkus", [fx.sku(fx.SPE_E5), fx.sku(fx.SPB)], "graph.subscribed_skus", 2),
    ("users(id,userPrincipalName,assignedLicenses)", [fx.user(1, [fx.SPE_E5]), fx.user(2, [fx.SPB])],
     "graph.user_licenses", 2),
    ("organization", [fx.organization()], "graph.organization", 1),
    ("domains", [fx.domain("contoso.example", "Managed"), fx.domain("fed.contoso.example", "Federated")],
     "graph.domains", 2)])
def test_each_graph_kind_is_read_with_its_request_line_and_is_complete_on_one_final_page(tmp_path, capsys, resource,
                                                                                         values, kind, n):
    root = _case(tmp_path)
    p = _file(root, "snap.json", fx.body(resource, values))
    req = fx.request(resource.split("(")[0] + ("?$select=id,userPrincipalName,assignedLicenses" if "(" in resource
                                                else ""))
    assert _intake(root, p, "--request", req) == 0
    out = capsys.readouterr().out
    (e,) = _entries(root)
    assert e["snapshot_kind"] == kind and e["records_parsed"] == n and e["completeness"] == "complete"
    assert e["shape"] == "snapshot.graph_json" and e["shape_status"] == "schema-derived"
    assert e["api_version"] == "v1.0" and e["snapshot"] == "2026-11-02T10:00:00Z" and e["store_schema"] == 3
    assert f"snapshot kind {kind}" in out and "completeness complete" in out
    assert json.loads((root / "case.json").read_text())["min_reader"] == "0.3.0"
    text = (root / "case.json").read_text()
    assert "user-01@" not in text and "Synthetic Contoso" not in text   # no value of an object in the manifest
    assert _rows(root, "SELECT count(*) FROM m365_snap_object")[0][0] == n
    assert all(v == {"populated": n} for v in e["field_states"].values())
    assert main(["verify", str(root)]) == 0


def test_the_list_is_told_by_its_context_and_without_a_request_line_its_completeness_is_not_evaluable(tmp_path,
                                                                                                      capsys):
    root = _case(tmp_path)
    p = _file(root, "skus.json", fx.body("subscribedSkus", [fx.sku(fx.SPB)]))
    assert _intake(root, p) == 1
    (e,) = _entries(root)
    assert e["snapshot_kind_basis"] == "odata_context" and e["completeness"] == "not_evaluable"
    assert "cap_not_evaluable" in e["qualifiers"]
    assert "not_evaluable" in capsys.readouterr().err


@pytest.mark.parametrize("query,state", [("?$select=id,authenticationType", "complete"),
                                         ("?$filter=isVerified eq true", "not_evaluable"),
                                         ("?$top=1", "not_evaluable"),
                                         ("?$search=\"id:contoso\"", "not_evaluable")])
def test_a_request_line_that_may_leave_objects_out_is_not_complete(tmp_path, query, state):
    root = _case(tmp_path)
    p = _file(root, "domains.json", fx.body("domains", [fx.domain("contoso.example", "Managed")]))
    assert _intake(root, p, "--request", fx.request("domains") + query) in (0, 1)
    (e,) = _entries(root)
    assert e["completeness"] == state
    if state != "complete":
        assert "only $select keeps every object" in e["completeness_reason"]


def test_a_next_link_makes_the_kind_incomplete(tmp_path, capsys):
    root = _case(tmp_path)
    p = _file(root, "skus.json", fx.body("subscribedSkus", [fx.sku(fx.SPB)], next_link=True))
    assert _intake(root, p, "--request", fx.request("subscribedSkus")) == 1
    (e,) = _entries(root)
    assert e["completeness"] == "incomplete" and "graph.next-link" in e["completeness_reason"]
    assert "what it does not hold is not evaluable, never absent" in capsys.readouterr().err


@pytest.mark.parametrize("data,args,why", [
    (fx.body("subscribedSkus", [fx.sku(fx.SPB)], context=False), (), "cannot be told"),
    (fx.body("subscribedSkus", [fx.sku(fx.SPB)]), ("--request", fx.request("domains")), "different lists"),
    (fx.body("auditLogs/signIns", []), (), "@odata.context does not name"),
    (fx.body("subscribedSkus", [fx.sku(fx.SPB)]), ("--request", fx.request("groups")), "not a snapshot kind"),
    (b'[{"UnifiedAuditLogIngestionEnabled": true}]', (), "only with the command line"),
    (b'{"UnifiedAuditLogIngestionEnabled": true}', ("--command", "Get-OrganizationConfig | ConvertTo-Json"),
     "not a cmdlet this version reads"),
    (fx.body("subscribedSkus", []), ("--command", fx.AALC), "Graph response body, and --command"),
    (b'{"UnifiedAuditLogIngestionEnabled": true}', ("--command", fx.AALC, "--request", fx.request("domains")),
     "both given"),
    (b"Foo,Bar\r\n1,2\r\n", ("--command", fx.MAILBOX_ALL), "names none of the properties"),
])
def test_a_file_whose_kind_or_layout_is_not_one_reading_is_refused_and_changes_nothing(tmp_path, capsys, data, args,
                                                                                       why):
    root = _case(tmp_path)
    p = _file(root, "snap.json", data)
    assert _intake(root, p, *args) == 3
    assert why in capsys.readouterr().err
    assert _entries(root) == []


def test_a_snapshot_needs_its_collection_time(tmp_path, capsys):
    root = _case(tmp_path)
    p = _file(root, "skus.json", fx.body("subscribedSkus", [fx.sku(fx.SPB)]))
    assert _intake(root, p, collected=None) == 3
    assert "needs --collected-utc" in capsys.readouterr().err and _entries(root) == []


@pytest.mark.parametrize("opt", [["--requested-start", "2026-11-01T00:00:00Z", "--requested-end",
                                  "2026-11-02T00:00:00Z"], ["--high-completeness", "yes"], ["--prefer-header", "yes"],
                                 ["--query-object", "x.json"]])
def test_options_a_snapshot_does_not_read_are_refused(tmp_path, capsys, opt):
    root = _case(tmp_path)
    p = _file(root, "skus.json", fx.body("subscribedSkus", [fx.sku(fx.SPB)]))
    assert _intake(root, p, *opt) in (2, 3)
    assert "not apply to" in capsys.readouterr().err


def test_command_is_refused_by_the_other_source_types(tmp_path, capsys):
    from tests import m365_ual_fixtures as ufx
    root = _case(tmp_path)
    p = _file(root, "ual.csv", ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(2)))
    assert main(["intake", str(root), str(p), "--source", "m365-ual", "--command", fx.AALC]) == 3
    assert "--command does not apply to --source m365-ual" in capsys.readouterr().err


def test_the_snapshot_label_is_the_one_given(tmp_path):
    root = _case(tmp_path)
    p = _file(root, "skus.json", fx.body("subscribedSkus", [fx.sku(fx.SPB)]))
    assert _intake(root, p, "--request", fx.request("subscribedSkus"), "--snapshot", "after-remediation") == 0
    (e,) = _entries(root)
    assert e["snapshot"] == "after-remediation" and e["snapshot_basis"] == "--snapshot"


def test_user_objects_without_assigned_licenses_are_not_in_export_never_unlicensed(tmp_path, capsys):
    root = _case(tmp_path)
    p = _file(root, "users.json", fx.body("users", [fx.user(1, select=False), fx.user(2, select=False)]))
    assert _intake(root, p, "--request", fx.request("users")) == 1
    (e,) = _entries(root)
    assert e["field_states"]["users_assigned_licenses"] == {"not_in_export": 2}
    assert "their licenses are not evaluable" in capsys.readouterr().err
    obs = _rows(root, "SELECT key_type, role, subject FROM m365_identity_obs ORDER BY key_type")
    assert obs == [("object_id", "target", "user")] * 2 + [("upn", "target", "user")] * 2


# ----- the tenant ---------------------------------------------------------------------------------------------------

def test_the_organization_names_the_case_tenant_and_a_later_file_of_another_is_refused(tmp_path, capsys):
    from tests import m365_ual_fixtures as ufx
    root = _case(tmp_path)
    p = _file(root, "org.json", fx.body("organization", [fx.organization()]))
    assert _intake(root, p, "--request", fx.request("organization")) == 0
    (e,) = _entries(root)
    assert e["tenant_ids"] == [fx.TENANT] and e["tenant_id"] == fx.TENANT and e["tenant_basis"] == "this_entry"
    other = _file(root, "org2.json", fx.body("organization", [fx.organization("11111111-2222-4333-8444-555555555555")]))
    assert _intake(root, other, "--request", fx.request("organization")) == 3
    assert "--allow-other-tenant" in capsys.readouterr().err
    ual = _file(root, "ual.csv", ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(2)))   # its records name another tenant
    assert main(["intake", str(root), str(ual), "--source", "m365-ual"]) == 3
    assert len(_entries(root)) == 1


def test_no_other_kind_names_a_tenant(tmp_path):
    root = _case(tmp_path)
    p = _file(root, "skus.json", fx.body("subscribedSkus", [fx.sku(fx.SPB)]))
    assert _intake(root, p, "--request", fx.request("subscribedSkus")) == 0
    assert _entries(root)[0]["tenant_ids"] == []


# ----- the cmdlet outputs --------------------------------------------------------------------------------------------

def test_admin_audit_log_config_json_is_one_object_and_complete(tmp_path, capsys):
    root = _case(tmp_path)
    p = _file(root, "aalc.json", b'{"UnifiedAuditLogIngestionEnabled": true, "AdminAuditLogEnabled": true}')
    assert _intake(root, p, "--command", fx.AALC) == 0
    (e,) = _entries(root)
    assert e["shape"] == "snapshot.powershell_json" and e["snapshot_kind"] == "exo.admin_audit_log_config"
    assert e["completeness"] == "complete" and e["collector"] == "exo-powershell"
    assert e["collector_basis"] == "stated by analyst, not reproduced" and "stated_by_analyst" in e["qualifiers"]
    assert "Security & Compliance PowerShell always returns False" in capsys.readouterr().err
    assert main(["verify", str(root)]) == 0


def test_two_admin_audit_log_config_objects_are_not_evaluable(tmp_path):
    root = _case(tmp_path)
    p = _file(root, "aalc.json", b'[{"UnifiedAuditLogIngestionEnabled": true}, {"UnifiedAuditLogIngestionEnabled": '
                                 b'false}]')
    assert _intake(root, p, "--command", fx.AALC) == 1
    assert _entries(root)[0]["completeness"] == "not_evaluable"


@pytest.mark.parametrize("command,state", [
    (fx.MAILBOX_ALL, "complete"),
    ("get-mailbox -resultsize unlimited | export-csv m.csv", "complete"),
    ("Get-Mailbox | Export-Csv m.csv", "not_evaluable"),
    ("Get-Mailbox -ResultSize Unlimited -Filter \"RecipientTypeDetails -eq 'UserMailbox'\" | Export-Csv m.csv",
     "not_evaluable"),
    ("Get-Mailbox user-01@contoso.example -ResultSize Unlimited | Export-Csv m.csv", "not_evaluable"),
    # an allowlist: an identity in any place, a switch, an abbreviated parameter or a later stage that drops objects
    ("Get-Mailbox -ResultSize Unlimited user-01@contoso.example | Export-Csv m.csv", "not_evaluable"),
    ("Get-Mailbox -ResultSize Unlimited -InactiveMailboxOnly | Export-Csv m.csv", "not_evaluable"),
    ("Get-Mailbox -ResultSize Unlimited -Archive | Export-Csv m.csv", "not_evaluable"),
    ("Get-Mailbox -ResultSize Unlimited -GroupMailbox | Export-Csv m.csv", "not_evaluable"),
    ("Get-Mailbox -ResultSize Unlimited -SoftDeletedMailbox | Export-Csv m.csv", "not_evaluable"),
    ("Get-Mailbox -ResultSize Unlimited -Fil \"Name -like 'a*'\" | Export-Csv m.csv", "not_evaluable"),
    ("Get-Mailbox -ResultSize Unlimited | Where-Object {$_.AuditEnabled} | Export-Csv m.csv", "not_evaluable"),
    ("Get-Mailbox -ResultSize Unlimited | Select-Object -First 10 | Export-Csv m.csv", "not_evaluable"),
    ("Get-Mailbox -ResultSize Unlimited | Export-Csv m.csv -Append", "not_evaluable"),
    ("Get-Mailbox -ResultSize Unlimited | Select-Object Name,ExchangeGuid,AuditEnabled | Export-Csv m.csv",
     "complete"),
])
def test_get_mailbox_is_complete_only_unnarrowed_with_result_size_unlimited(tmp_path, command, state):
    root = _case(tmp_path)
    p = _file(root, "mbx.csv", fx.csv_bytes([fx.mailbox(1), fx.mailbox(2)]))
    assert _intake(root, p, "--command", command) in (0, 1)
    (e,) = _entries(root)
    assert e["completeness"] == state and e["records_parsed"] == 2 and e["type_line_skipped"] is True
    assert e["shape"] == "snapshot.powershell_csv" and e["snapshot_kind"] == "exo.mailbox_audit"
    assert "@" not in json.dumps(e)   # a command line that names a mailbox by its address is kept masked
    assert main(["verify", str(root)]) == 0


def test_the_command_line_is_masked_in_the_audit_log(tmp_path):
    root = _case(tmp_path)
    p = _file(root, "mbx.csv", fx.csv_bytes([fx.mailbox(1)]))
    assert _intake(root, p, "--command", "Get-Mailbox -Identity user-01@contoso.example | Export-Csv m.csv") == 1
    log = (root / "logs" / "valkyrie-audit.jsonl").read_text()
    assert "user-01@contoso.example" not in log and "<email>" in log


def test_mailbox_values_that_are_not_what_the_pages_name_are_counted_by_state(tmp_path, capsys):
    root = _case(tmp_path)
    rows = [fx.mailbox(1), {**fx.mailbox(2), "AuditEnabled": "System.Object[]"}, {**fx.mailbox(3), "AuditEnabled": ""},
            fx.mailbox(4, guid=False)]
    p = _file(root, "mbx.csv", fx.csv_bytes(rows))
    assert _intake(root, p, "--command", fx.MAILBOX_ALL) == 1
    (e,) = _entries(root)
    assert e["field_states"]["mbx_audit_enabled"] == {"populated": 2, "serialization_damaged": 1,
                                                      "absent_or_empty": 1}
    assert e["field_states"]["mbx_exchange_guid"] == {"populated": 3, "absent_or_empty": 1}
    keys = sorted(k for (k,) in _rows(root, "SELECT object_key FROM m365_snap_object"))
    assert len(keys) == 4 and "Synthetic User 04" in keys   # keyed by Name where ExchangeGuid is empty
    assert "AuditEnabled is read as the state at collection" in capsys.readouterr().err


def test_an_enum_written_as_its_number_is_unparseable(tmp_path):
    root = _case(tmp_path)
    p = _file(root, "mbx.json", json.dumps([{**fx.mailbox(1), "RecipientTypeDetails": 2, "AuditEnabled": True}])
              .encode())
    assert _intake(root, p, "--command", "Get-Mailbox -ResultSize Unlimited | ConvertTo-Json") == 1
    e = _entries(root)[0]
    assert e["field_states"]["mbx_recipient_type_details"] == {"unparseable": 1}
    assert e["field_states"]["mbx_audit_enabled"] == {"populated": 1}


def test_a_mailbox_without_any_key_and_a_row_of_the_wrong_width_are_rejected(tmp_path):
    root = _case(tmp_path)
    data = fx.csv_bytes([{"Name": "", "ExchangeGuid": "", "AuditEnabled": "True"}]) + b'"a","b"\r\n'
    p = _file(root, "mbx.csv", data)
    assert _intake(root, p, "--command", fx.MAILBOX_ALL) == 1
    (e,) = _entries(root)
    assert e["records_parsed"] == 0 and e["records_rejected"] == 2
    assert sorted(r for (r,) in _rows(root, "SELECT reason FROM m365_snap_reject")) == [
        "2 cell(s), the header names 3", "no ExchangeGuid, Identity, Name that identifies the object"]
    assert main(["verify", str(root)]) == 0


# ----- verify, show, inspect ----------------------------------------------------------------------------------------

def test_verify_finds_a_changed_object(tmp_path, capsys):
    root = _case(tmp_path)
    p = _file(root, "skus.json", fx.body("subscribedSkus", [fx.sku(fx.SPB)]))
    assert _intake(root, p, "--request", fx.request("subscribedSkus")) == 0
    con = duckdb.connect(str(Case.open(root).db_path))
    con.execute("UPDATE m365_snap_object SET attrs = '{}'")
    con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) != 0
    assert "fail the check of their derived values" in capsys.readouterr().out


def test_show_finds_a_snapshot_object(tmp_path, capsys):
    root = _case(tmp_path)
    p = _file(root, "skus.json", fx.body("subscribedSkus", [fx.sku(fx.SPB)]))
    assert _intake(root, p, "--request", fx.request("subscribedSkus")) == 0
    rid = _rows(root, "SELECT record_id FROM m365_snap_object")[0][0]
    capsys.readouterr()
    assert main(["show", str(root), rid[:16]]) == 0
    assert "cbdc14ab-d96c-4c30-b9f4-6ada7cdc1d46" in capsys.readouterr().out


def test_inspect_reads_a_snapshot_as_intake_would(tmp_path, capsys):
    f = tmp_path / "skus.json"
    f.write_bytes(fx.body("subscribedSkus", [fx.sku(fx.SPB)]))
    assert main(["m365", "inspect", str(f), "--request", fx.request("subscribedSkus")]) == 0
    out = capsys.readouterr().out
    assert "family m365-snapshot" in out and "snapshot kind graph.subscribed_skus" in out
    assert "completeness complete" in out and "SPB" not in out   # no value of an object is shown
    g = tmp_path / "mbx.csv"
    g.write_bytes(fx.csv_bytes([fx.mailbox(1)]))
    assert main(["m365", "inspect", str(g), "--command", "Get-Mailbox | Export-Csv m.csv"]) == 1
    out = capsys.readouterr()
    assert "exo.mailbox_audit" in out.out and "Synthetic User" not in out.out + out.err
    assert "the exo.mailbox_audit snapshot is not_evaluable" in out.err
    assert main(["m365", "inspect", str(g)]) == 3   # a cmdlet output without its command line
