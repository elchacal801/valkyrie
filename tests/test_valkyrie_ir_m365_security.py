"""The UAL security record types (valkyrie_ir.m365.ual.security): 28, 29, 40, 41, 47, 51, 61, 64 and 65 read by
the AuditData keys of their schema sections, with their field states, their smtp_address observations, the counts
intake records, and verify's note for an entry of an earlier shape_version.

Fixtures: SCHEMA-DERIVED records (tests/m365_ual_fixtures.py common-schema records with the keys of each type's table
on the Office 365 Management Activity API schema page, checked 2026-11-15); none is a capture.
"""

import json

import duckdb
import pytest

from tests import m365_ual_fixtures as fx
from valkyrie_ir import fields
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import ual
from valkyrie_ir.m365.ual import security

EMAIL = {"DetectionType": "Inline", "DetectionMethod": "URL detonation", "InternetMessageId": "<m1@phish.example>",
         "NetworkMessageId": "0a1b2c3d-0000-4000-8000-00000000bb01", "P1Sender": "bounce@phish.example",
         "P2Sender": "it@phish.example", "Policy": 4, "Recipients": ["jo@contoso.example", "al@contoso.example"],
         "SenderIp": "203.0.113.9", "Subject": "Synthetic", "Verdict": "Phish", "MessageTime": "2026-10-01T08:00:00Z",
         "EventDeepLink": "https://security.example/x", "Delivery Action": "Delivered",
         "Original Delivery location": "Inbox", "Latest Delivery location": "Quarantine",
         "Directionality": "Inbound", "ThreatsAndDetectionTech": ["Phish: [URL detonation]"]}


def _derive(ad: dict):
    return ual.derive({"AuditData": json.dumps(ad)}, "ual.purview_csv", "r" * 64)


@pytest.mark.parametrize("rt", [28, "28", "ThreatIntelligence"])
def test_record_type_28_is_read_by_the_email_events_table_whatever_form_its_record_type_takes(rt):
    d = _derive(fx.audit_data(1, RecordType=rt, **EMAIL))
    assert d.security == (28, 0)
    st = {k: v for k, v in d.states.items() if k.startswith("rt28_")}
    assert st["rt28_latest_delivery_location"] == "populated" and st["rt28_recipients"] == "populated"
    assert st["rt28_internet_message_id"] == "populated" and st["rt28_auth_details"] == "not_in_export"
    smtp = [(o.field, o.role, o.subject) for o in d.observations if o.key_type == "smtp_address"]
    assert smtp == [("rt28_p1_sender", "sender", "p1_sender"), ("rt28_p2_sender", "sender", "p2_sender"),
                    ("rt28_recipients", "recipient", "recipient[0]"), ("rt28_recipients", "recipient", "recipient[1]")]
    assert all(o.role != "actor" for o in d.observations if o.key_type == "smtp_address")


def test_a_key_spelled_otherwise_than_the_page_is_counted_never_read_as_the_pages_key():
    ad = fx.audit_data(1, RecordType=28, **{k: v for k, v in EMAIL.items() if k != "Latest Delivery location"},
                       LatestDeliveryLocation="Quarantine")
    d = _derive(ad)
    assert d.states["rt28_latest_delivery_location"] == "not_in_export"
    assert d.security == (28, 1)   # the run-together key is outside the schema, counted


def test_recipients_that_are_not_a_list_are_unparseable():
    d = _derive(fx.audit_data(1, RecordType=28, Recipients="jo@contoso.example"))
    assert d.states["rt28_recipients"] == "unparseable"
    assert not [o for o in d.observations if o.field == "rt28_recipients"]


@pytest.mark.parametrize("rt,keys,state_field", [
    (41, {"AppName": "Mail", "URLClickAction": 4, "SourceId": "x", "TimeOfClick": "2026-10-01T08:00:00Z",
          "URL": "https://phish.example", "UserIp": "198.51.100.2"}, "rt41_url_click_action"),
    (47, {"FileData": {"FileName": "a.docx"}, "SourceWorkload": 0, "DetectionMethod": "File detonation"},
     "rt47_file_data"),
    (40, {"AlertId": "0a1b2c3d-0000-4000-8000-00000000cc01", "AlertType": "System", "Name": "x"}, "rt40_alert_id"),
    (51, {"Event": "Listed", "EventValue": "jo@contoso.example"}, "rt51_event"),
    (64, {"InvestigationId": "i1", "InvestigationType": "Zapped Phish", "Status": "Running"}, "rt64_investigation_id"),
    (65, {"RequestType": 2, "RequestSource": 0, "ReleaseTo": "jo@contoso.example"}, "rt65_request_type"),
])
def test_each_type_is_read_by_its_table(rt, keys, state_field):
    d = _derive(fx.audit_data(1, RecordType=rt, **keys))
    assert d.security[0] == rt and d.states[state_field] == "populated"
    assert set(k for k in d.states if k.startswith("rt")) == {f.name for f in security.FIELD_MAPS[rt].fields}
    smtp = [o for o in d.observations if o.key_type == "smtp_address"]
    assert [(o.field, o.role) for o in smtp] == ([("rt65_release_to", "recipient")] if rt == 65 else [])


@pytest.mark.parametrize("rt", [29, 61])
def test_types_without_a_table_of_keys_are_read_by_the_common_schema_only(rt):
    d = _derive(fx.audit_data(1, RecordType=rt, Extra="x"))
    assert d.security == (rt, 1) and not [k for k in d.states if k.startswith("rt")]


@pytest.mark.parametrize("rt", [40, "40", "SecurityComplianceAlerts"])
def test_an_alerts_user_id_is_no_identity_observation(rt):
    """The page says "The UserId and UserKey of these events are always SecurityComplianceAlerts" (Q33, answered):
    the UserId of a record type 40 names no user. Another type's UserId still is a UPN observation."""
    d = _derive(fx.audit_data(1, RecordType=rt, UserId="SecurityComplianceAlerts", UserKey="SecurityComplianceAlerts",
                              Workload="SecurityComplianceCenter"))
    assert d.states["user_id"] == "populated"
    assert [o for o in d.observations if o.field.startswith("user")] == []
    d = _derive(fx.audit_data(1, RecordType=28, UserId="jo@contoso.example", **EMAIL))
    assert [(o.field, o.key_type) for o in d.observations if o.field == "user_id"] == [("user_id", "upn")]


def test_records_of_other_types_get_no_security_state():
    d = _derive(fx.audit_data(1))
    assert d.security is None and not [k for k in d.states if k.startswith("rt")]
    assert [s.name for s in ual.FIELD_MAP.fields] == [k for k in d.states if k in {s.name for s in
                                                                                    ual.FIELD_MAP.fields}]


def test_the_field_maps_name_valid_fields():
    for rt, fm in security.FIELD_MAPS.items():
        assert fm.problems() == [] and all(f.name.startswith(f"rt{rt}_") for f in fm.fields)
    assert set(security.FIELD_MAPS) == set(security.MEMBERS)
    for f in security.FIELD_MAPS[28].fields:
        assert f.name != "rt28_policyaction"   # the page's second Policy row names no key


def _case_with(tmp_path, records):
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    p = root / "evidence" / "ual.csv"
    rows = [fx.sual_row(r, i, len(records)) for i, r in enumerate(records, 1)]
    p.write_bytes(fx.csv_bytes(fx.SUAL_HEADER, rows))
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "m365-ual"]) in (0, 1)
    return root


def test_intake_counts_the_security_records_and_verify_reads_them_again(tmp_path):
    recs = [fx.audit_data(1, RecordType=28, **EMAIL), fx.audit_data(2, RecordType=64, InvestigationId="i"),
            fx.audit_data(3)]
    root = _case_with(tmp_path, recs)
    (e,) = json.loads((root / "case.json").read_text())["evidence"]
    assert e["security_record_types"] == {"28": 1, "64": 1} and e["security_keys_not_in_schema"] == 0
    assert e["shape_version"] == 3
    assert e["field_states"]["rt28_recipients"] == {"populated": 1}
    assert main(["verify", str(root)]) == 0


def test_an_entry_without_security_records_has_no_security_keys(tmp_path):
    root = _case_with(tmp_path, [fx.audit_data(1), fx.audit_data(2)])
    (e,) = json.loads((root / "case.json").read_text())["evidence"]
    assert "security_record_types" not in e and not [f for f in e["field_states"] if f.startswith("rt")]


def test_verify_notes_an_entry_read_under_shape_version_2_whose_states_differ(tmp_path, capsys):
    """An entry of shape_version 2 holding a security record got none of its type's states; this version derives
    them, so verify reports the difference and says it may be the two readings."""
    root = _case_with(tmp_path, [fx.audit_data(1, RecordType=28, **EMAIL)])
    data = json.loads((root / "case.json").read_text())
    data["evidence"][0]["shape_version"] = 2
    con = duckdb.connect(str(Case.open(root).db_path))
    con.execute(f"DELETE FROM {fields.FIELD_STATS_TABLE} WHERE field LIKE 'rt28_%'")
    con.close()
    case = Case.open(root)
    case.data = data
    case.save()
    capsys.readouterr()
    main(["verify", str(root)])
    out = capsys.readouterr().out
    assert "shape_version 2" in out and "may be the two readings" in out


def test_keys_outside_the_table_are_noted_at_intake_and_inspect_lists_the_security_states(tmp_path, capsys):
    ad = fx.audit_data(1, RecordType=28, **{k: v for k, v in EMAIL.items() if k != "Latest Delivery location"},
                       LatestDeliveryLocation="Quarantine")
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    p = root / "evidence" / "ual.csv"
    p.write_bytes(fx.csv_bytes(fx.SUAL_HEADER, [fx.sual_row(ad, 1, 1)]))
    p.chmod(0o444)
    capsys.readouterr()
    assert main(["intake", str(root), str(p), "--source", "m365-ual"]) in (0, 1)
    err = capsys.readouterr().err
    assert "1 AuditData key(s) of security record types" in err and "LatestDeliveryLocation" in err
    assert main(["m365", "inspect", str(p)]) in (0, 1)
    out = capsys.readouterr().out
    assert "rt28_latest_delivery_location: not_in_export 1" in out and "security record types: 28: 1" in out
