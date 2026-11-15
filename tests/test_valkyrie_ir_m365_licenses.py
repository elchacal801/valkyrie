"""The license rules of valkyrie_ir.m365.licenses: Defender for Office 365 from a license snapshot, the absence of each
UAL security record type by its rule (Q19: record type 28 without a license snapshot showing Defender for Office 365
is not evaluable, never "no detections"), the coverage findings that carry it, the per-user retention class, the
auditing status at collection and the federated domains.

Fixtures: SCHEMA-DERIVED snapshot objects (tests/m365_snapshot_fixtures.py), as the snapshot state holds them; one
test reads them through intake.
"""

import json

import duckdb
import pytest

from tests import m365_snapshot_fixtures as fx
from valkyrie_ir import coverage
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.knowledge import dated
from valkyrie_ir.m365 import licenses as L
from valkyrie_ir.m365.ual import security


def _kind(objs: dict, completeness="complete") -> dict:
    return {"snapshot": "s1", "completeness": completeness, "reason": "", "objects": objs, "evidence_ids": [1]}


def _skus(*specs, completeness="complete", **kw) -> dict:
    return {"graph.subscribed_skus": _kind({s[0]: fx.sku(s, **kw) for s in specs}, completeness)}


def test_the_knowledge_files_hold_every_security_record_type_and_the_plans():
    rts = dated.m365("security_record_types")
    assert {e["record_type"] for e in rts.entries} == set(security.MEMBERS)
    assert {e["record_type"]: e["member"] for e in rts.entries} == security.MEMBERS
    lic = dated.m365("licenses")
    grants = {e["service_plan_name"]: e["grants"] for e in lic.entries if e["kind"] == "service_plan"}
    assert grants["ATP_ENTERPRISE"] == "defender_plan1" and grants["THREAT_INTELLIGENCE"] == "defender_plan2"
    assert all(s.url.startswith("https://learn.microsoft.com/") for s in lic.sources + rts.sources)


@pytest.mark.parametrize("st,plan1,plan2", [
    ({}, "not_established", "not_established"),
    (_skus(fx.SPB), "shown", "not_shown"),
    (_skus(fx.SPE_E5), "shown", "shown"),
    (_skus(fx.BUSINESS_STANDARD), "not_shown", "not_shown"),
    (_skus(fx.BUSINESS_STANDARD, completeness="incomplete"), "not_established", "not_established"),
    (_skus(fx.SPB, completeness="not_evaluable"), "shown", "not_established"),
    (_skus(fx.SPE_E5, status="LockedOut"), "not_shown", "not_shown"),
    # the subscribedSku page defines only Enabled and LockedOut: the other values it lists are not read either way
    (_skus(fx.SPE_E5, status="Suspended"), "not_established", "not_established"),
    (_skus(fx.SPE_E5, status="Warning"), "not_established", "not_established"),
    (_skus(fx.SPE_E5, status="Deleted"), "not_established", "not_established"),
    (_skus(fx.SPE_E5, provisioning="Disabled"), "not_shown", "not_shown"),
    (_skus(fx.SPE_E5, provisioning="PendingActivation"), "not_established", "not_established"),
    (_skus(fx.SPE_E5, status="SomethingNew"), "not_established", "not_established"),
    (_skus(fx.SPE_E5, provisioning="SomethingNew"), "not_established", "not_established"),
])
def test_defender_is_shown_only_by_a_plan_in_force_and_absent_only_in_a_complete_snapshot(st, plan1, plan2):
    d = L.defender(st)
    assert (d["plan1"], d["plan2"]) == (plan1, plan2)


@pytest.mark.parametrize("st", [{}, _skus(fx.BUSINESS_STANDARD), _skus(fx.BUSINESS_STANDARD, completeness="incomplete"),
                                _skus(fx.SPB, completeness="not_evaluable", status="Deleted")])
def test_type_28_absence_without_a_snapshot_showing_defender_is_not_evaluable(st):
    a = L.absence(28, L.defender(st))
    assert a["answer"] == "not_evaluable" and "never 'no detections'" in a["reason"]
    assert set(a["claims"]) == {"B2", "B4"}


@pytest.mark.parametrize("st,want", [
    (_skus(fx.SPB), {28: "evaluable", 41: "evaluable", 47: "evaluable", 64: "license_excludes"}),
    (_skus(fx.SPE_E5), {28: "evaluable", 41: "evaluable", 47: "evaluable", 64: "evaluable"}),
    (_skus(fx.BUSINESS_STANDARD), {28: "not_evaluable", 41: "license_excludes", 47: "license_excludes",
                                   64: "license_excludes"}),
    ({}, {28: "not_evaluable", 41: "not_evaluable", 47: "not_evaluable", 64: "not_evaluable"}),
    (_skus(fx.SPB, completeness="incomplete"), {28: "evaluable", 64: "not_evaluable"}),
])
def test_the_absence_of_each_defender_type_follows_its_rule(st, want):
    d = L.defender(st)
    assert {rt: L.absence(rt, d)["answer"] for rt in want} == want
    for rt in (29, 40, 51, 61, 65):   # no license rule
        assert L.absence(rt, d)["answer"] == "evaluable"


def test_records_of_a_type_are_never_excluded_by_a_license():
    d = L.defender(_skus(fx.BUSINESS_STANDARD))
    assert L.absence(64, d, present=True)["answer"] == "present"
    assert L.coverage_findings(_window(), d, present_types={41, 47, 64, 28}) == []


def _window():
    return coverage.Window("2026-10-01T00:00:00Z", "2026-10-03T00:00:00Z", "earliest_requested_start",
                           "latest_collected_utc")


def test_the_findings_give_cells_whose_empty_query_is_never_none():
    win = _window()
    d = L.defender(_skus(fx.BUSINESS_STANDARD))
    found = L.coverage_findings(win, d)
    by = {f.scope.record_class: (f.code, f.cause) for f in found}
    assert by == {"security.rt28": ("recording_not_established", None),
                  "security.rt41": ("not_recording", "license_excludes"),
                  "security.rt47": ("not_recording", "license_excludes"),
                  "security.rt64": ("not_recording", "license_excludes")}
    files = tuple(coverage.FileSpan(f.scope, win.start, win.end, 7) for f in found)
    cells = coverage.combine([coverage.Rule("t", files=files, findings=tuple(found))], win)
    for c in cells:
        ans = coverage.query_answer(c, 0)
        assert ans["answer"] == c["code"] != "covered" and ans["text"].startswith("not evaluable")


@pytest.mark.parametrize("licenses_of,disabled,skus,want", [
    ([fx.SPE_E5], (), (fx.SPE_E5,), "e5_class_user"),
    ([fx.E5_COMPLIANCE], (), (fx.E5_COMPLIANCE,), "e5_class_user"),
    ([fx.SPB], (), (fx.SPB,), "audit_standard"),
    ([], (), (fx.SPB,), "audit_standard"),
    ([fx.SPE_E5], (fx.ADVANCED_AUDITING[0],), (fx.SPE_E5,), "not_established"),
    ([fx.OTHER_WITH_AUDITING], (), (fx.OTHER_WITH_AUDITING,), "not_established"),
    ([fx.SPE_E5], (), (fx.SPB,), "not_established"),            # the user's SKU is not in the SKU snapshot
    ([fx.SPB, fx.SPE_E5], (), (fx.SPB, fx.SPE_E5), "e5_class_user"),
])
def test_the_retention_class_of_a_user(licenses_of, disabled, skus, want):
    u = fx.user(1, licenses_of, disabled=disabled)
    st = {**_skus(*skus), "graph.user_licenses": _kind({u["id"]: u})}
    assert L.user_retention(st, upn=u["userPrincipalName"])["class"] == want
    assert L.user_retention(st, object_id=u["id"].upper())["class"] == want


def test_a_user_not_in_the_snapshot_or_without_licenses_selected_is_not_established():
    u = fx.user(1, select=False)
    st = {**_skus(fx.SPB), "graph.user_licenses": _kind({u["id"]: u})}
    assert L.user_retention(st, upn=u["userPrincipalName"])["class"] == "not_established"
    assert L.user_retention(st, upn="nobody@contoso.example")["class"] == "not_established"
    assert L.user_retention({}, upn="nobody@contoso.example")["class"] == "not_established"
    st[next(iter(_skus(fx.SPB)))]["objects"][fx.SPB[0]]["capabilityStatus"] = "Unheard"
    v = fx.user(2, [fx.SPB])
    st["graph.user_licenses"]["objects"][v["id"]] = v
    assert L.user_retention(st, upn=v["userPrincipalName"])["class"] == "not_established"


@pytest.mark.parametrize("value,want", [(True, "on_at_collection"), ("True", "on_at_collection"),
                                        (False, "not_established"), ("x", "not_established")])
def test_auditing_at_collection_is_only_ever_on_or_not_established(value, want):
    st = {"exo.admin_audit_log_config": _kind({"organization": {"UnifiedAuditLogIngestionEnabled": value}})}
    assert L.auditing_at_collection(st)["state"] == want
    assert L.auditing_at_collection({})["state"] == "not_established"


def test_federated_domains():
    st = {"graph.domains": _kind({"a.example": {"authenticationType": "Managed"},
                                  "b.example": {"authenticationType": "Federated"}})}
    assert L.federated_domains(st) == {"domains": ["b.example"], "state": "complete"}
    assert L.federated_domains({})["state"] == "not_established"


def test_the_state_of_a_case_takes_the_latest_snapshot_of_each_kind(tmp_path):
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    for name, specs, at in (("a.json", [fx.SPB], "2026-11-01T10:00:00Z"),
                            ("b.json", [fx.SPE_E5], "2026-11-02T10:00:00Z")):
        p = root / "evidence" / name
        p.write_bytes(fx.body("subscribedSkus", [fx.sku(s) for s in specs]))
        p.chmod(0o444)
        assert main(["intake", str(root), str(p), "--source", "m365-snapshot", "--collected-utc", at, "--request",
                     fx.request("subscribedSkus")]) == 0
    c = Case.open(root)
    con = duckdb.connect(str(c.db_path), read_only=True)
    try:
        st = L.state(c, con)
    finally:
        con.close()
    k = st["graph.subscribed_skus"]
    assert k["snapshot"] == "2026-11-02T10:00:00Z" and k["evidence_ids"] == [2] and list(k["objects"]) == [fx.SPE_E5[0]]
    assert L.defender(st)["plan2"] == "shown"
    assert json.loads((root / "case.json").read_text())["evidence"][1]["completeness"] == "complete"


@pytest.mark.parametrize("status", ["Warning", "Suspended", "Deleted", "Unheard"])
def test_a_sku_whose_status_the_page_does_not_define_leaves_the_retention_not_established(status):
    u = fx.user(1, [fx.SPB])
    st = {**_skus(fx.SPB, status=status), "graph.user_licenses": _kind({u["id"]: u})}
    assert L.user_retention(st, upn=u["userPrincipalName"])["class"] == "not_established"
    st = {**_skus(fx.SPB, status="LockedOut"), "graph.user_licenses": _kind({u["id"]: u})}
    assert L.user_retention(st, upn=u["userPrincipalName"])["class"] == "audit_standard"
