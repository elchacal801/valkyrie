"""One tenant per case (design section 6.13, Q12): the case's tenant from a declaration or the first Microsoft 365
evidence, the refusal of a file whose records name another tenant (exit 3, nothing changed), --allow-other-tenant
and its cross-tenant label, and the comparison of a declared tenant with the evidence (m365 declare). Fixtures:
synthetic and schema-derived UAL CSV (tests/m365_ual_fixtures.py) and Graph lists (tests/m365_entra_fixtures.py)."""

import json
from pathlib import Path

import duckdb
import pytest

from tests import m365_entra_fixtures as efx
from tests import m365_ual_fixtures as fx
from valkyrie_ir import declarations as dl
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import tenant

OTHER = "1a2b3c4d-0000-4000-8000-00000000beef"


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _file(root: Path, name: str, rows: list) -> Path:
    p = root / "evidence" / name
    p.write_bytes(fx.csv_bytes(fx.SUAL_HEADER, rows))
    p.chmod(0o444)
    return p


def _rows(n: int, first: int = 0, org: str = fx.TENANT) -> list:
    return [fx.sual_row(fx.audit_data(first + k, OrganizationId=org), k + 1, n) for k in range(n)]


def _intake(root, path, *extra, source="m365-ual"):
    return main(["intake", str(root), str(path), "--source", source, *extra])


def _data(root):
    return json.loads((root / "case.json").read_text(encoding="utf-8"))


def _state(root):
    """Everything intake may change: the manifest, the audit log and the store's rows."""
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        rows = {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
                for (t,) in con.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'main' "
                                        "AND table_type = 'BASE TABLE'").fetchall()}
    finally:
        con.close()
    return (root / "case.json").read_bytes(), (root / "logs" / "valkyrie-audit.jsonl").read_bytes(), rows


def test_the_first_file_sets_the_case_tenant_and_a_file_of_another_tenant_is_refused(tmp_path, capsys):
    root = _case(tmp_path)
    assert _intake(root, _file(root, "a.csv", _rows(2))) == 0
    (e,) = _data(root)["evidence"]
    assert e["tenant_id"] == fx.TENANT and e["tenant_basis"] == "this_entry"
    assert "the case's tenant is now" in capsys.readouterr().err
    b = _file(root, "b.csv", _rows(2, 10, OTHER))
    before = _state(root)
    assert _intake(root, b) == 3
    err = capsys.readouterr().err
    assert f"2 record(s) name 1 tenant ID(s) other than the case's tenant ({fx.TENANT}, evidence 1)" in err
    assert "--allow-other-tenant REASON" in err and "Nothing was changed for this file" in err
    after = _state(root)
    assert after[0] == before[0] and after[2] == before[2]   # manifest and store unchanged
    # the failure is recorded in the audit log, and nothing else
    log = [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]
    assert log[-1]["command"] == "intake (failed)" and len(_data(root)["evidence"]) == 1


def test_a_file_of_the_case_tenant_is_read_against_it(tmp_path):
    root = _case(tmp_path)
    assert _intake(root, _file(root, "a.csv", _rows(2))) == 0
    assert _intake(root, _file(root, "b.csv", _rows(2, 10, fx.TENANT.upper()))) == 0
    e = _data(root)["evidence"][1]
    assert e["tenant_id"] == fx.TENANT and e["tenant_basis"] == "evidence 1" and "cross_tenant" not in e


def test_allow_other_tenant_keeps_the_records_and_labels_them(tmp_path, capsys):
    root = _case(tmp_path)
    assert _intake(root, _file(root, "a.csv", _rows(2))) == 0
    rows = _rows(1, 10) + [fx.sual_row(fx.audit_data(11, OrganizationId=OTHER), 2, 3),
                          fx.sual_row(fx.audit_data(12, OrganizationId=OTHER), 3, 3)]
    rows[0]["ResultCount"] = "3"
    reason = "guest activity of a partner tenant, see ticket of admin@contoso.example"
    capsys.readouterr()
    assert _intake(root, _file(root, "b.csv", rows), "--allow-other-tenant", reason) == 1
    io = capsys.readouterr()
    assert "2 record(s) name another tenant than the case's" in io.err
    assert f"cross-tenant records kept (--allow-other-tenant): 2 naming {OTHER}" in io.out
    e = _data(root)["evidence"][1]
    assert e["records_parsed"] == 3 and e["tenant_id"] == fx.TENANT
    assert e["cross_tenant"] == {"reason": "guest activity of a partner tenant, see ticket of <email>",
                                 "tenant_ids": [OTHER], "records": 2}
    # the address in the reason is masked in the audit log's command line
    log = (root / "logs" / "valkyrie-audit.jsonl").read_text()
    assert "admin@contoso.example" not in log
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        n = con.execute("SELECT count(*) FROM m365_ual WHERE evidence_id = 2 AND organization_id = ?",
                        [OTHER]).fetchone()[0]
    finally:
        con.close()
    assert n == 2
    # the declared case tenant agrees with the evidence: the cross-tenant records are not the entry's own tenant
    assert main(["m365", "declare", str(root), "--tenant-id", fx.TENANT]) == 0
    assert "compared with evidence 1, 2, which agrees with it" in capsys.readouterr().err
    assert main(["verify", str(root)]) == 0


def test_a_declared_tenant_is_the_case_tenant(tmp_path, capsys):
    root = _case(tmp_path)
    assert main(["m365", "declare", str(root), "--tenant-id", OTHER]) == 0
    assert "was not compared with evidence" in capsys.readouterr().err
    assert _intake(root, _file(root, "a.csv", _rows(2))) == 3
    assert f"({OTHER}, declared with m365 declare (declaration 1))" in capsys.readouterr().err
    assert _intake(root, _file(root, "b.csv", _rows(2, 5, OTHER))) == 0
    e = _data(root)["evidence"][0]
    assert e["tenant_id"] == OTHER and e["tenant_basis"] == "declared with m365 declare (declaration 1)"


def test_a_file_of_several_tenants_is_refused_while_the_case_has_none(tmp_path, capsys):
    root = _case(tmp_path)
    rows = _rows(1) + [fx.sual_row(fx.audit_data(1, OrganizationId=OTHER), 2, 2)]
    rows[0]["ResultCount"] = "2"
    f = _file(root, "a.csv", rows)
    for extra in ((), ("--allow-other-tenant", "partner")):
        assert _intake(root, f, *extra) == 3
        assert "the case has no tenant yet" in capsys.readouterr().err
    assert _data(root)["evidence"] == []
    assert main(["m365", "declare", str(root), "--tenant-id", fx.TENANT]) == 0
    assert _intake(root, f, "--allow-other-tenant", "partner") == 1
    assert _data(root)["evidence"][0]["cross_tenant"]["records"] == 1


def test_records_without_an_organization_id_are_not_counted(tmp_path):
    root = _case(tmp_path)
    ad = fx.audit_data(0)
    del ad["OrganizationId"]
    assert _intake(root, _file(root, "a.csv", [fx.sual_row(ad, 1, 1)])) == 0
    e = _data(root)["evidence"][0]
    assert e["tenant_id"] is None and e["tenant_basis"].startswith("none")


def test_a_declaration_that_the_evidence_contradicts_is_a_conflict(tmp_path, capsys):
    root = _case(tmp_path)
    assert _intake(root, _file(root, "a.csv", _rows(2))) == 0
    capsys.readouterr()
    assert main(["m365", "declare", str(root), "--tenant-id", OTHER]) == 1
    err = capsys.readouterr().err
    assert f"--tenant-id '{OTHER}'" in err and "is contradicted by the tenant IDs of evidence 1" in err


def test_entra_records_name_no_organization_tenant_and_are_read_against_the_case_tenant(tmp_path):
    root = _case(tmp_path)
    assert _intake(root, _file(root, "a.csv", _rows(2))) == 0
    p = root / "evidence" / "si.json"
    p.write_bytes(efx.body_bytes(efx.body([efx.signin_beta(0, homeTenantId=OTHER)], version="beta")))
    assert _intake(root, p, "--prefer-header", "yes", source="entra-signins") == 1
    e = _data(root)["evidence"][1]
    assert e["tenant_ids"] == [] and e["tenant_id"] == fx.TENANT and e["tenant_basis"] == "evidence 1"
    assert e["home_tenant_ids"] == [OTHER] and "cross_tenant" not in e
    # an Entra entry states no tenant fact
    assert [f.evidence_ids for f in dl.tenant_facts(_data(root))] == [(1,)]


def test_an_entry_written_before_tenant_id_was_recorded_still_gives_the_case_tenant():
    data = {"evidence": [{"evidence_id": 1, "source_type": "m365-ual", "role": "parsed", "tenant_ids": [fx.TENANT]},
                         {"evidence_id": 2, "source_type": "sendgrid-config", "role": "parsed",
                          "tenant_id": OTHER}]}
    assert tenant.case_tenant(data) == (fx.TENANT, "evidence 1")
    data["evidence"].insert(0, {"evidence_id": 0, "source_type": "m365-ual", "role": "parsed",
                                "tenant_ids": [fx.TENANT, OTHER]})
    assert tenant.case_tenant(data) == (fx.TENANT, "evidence 1")
    assert tenant.case_tenant({"evidence": []}) == (None, None)


@pytest.mark.parametrize("reason", ["", " ", "x" * 501, "line\nbreak"])
def test_a_reason_is_printable_text(reason):
    with pytest.raises(ValueError, match="--allow-other-tenant"):
        tenant.check_reason(reason)


def test_an_unused_allow_other_tenant_is_recorded_and_noted(tmp_path, capsys):
    root = _case(tmp_path)
    assert _intake(root, _file(root, "a.csv", _rows(2)), "--allow-other-tenant", "partner") == 0
    assert _data(root)["evidence"][0]["allow_other_tenant_unused"] == "no record names a tenant other than the case's"
    assert "--allow-other-tenant was given and not used" in capsys.readouterr().err
    p = root / "evidence" / "si.json"
    p.write_bytes(efx.body_bytes(efx.body([efx.signin_v1(0)])))
    assert _intake(root, p, "--allow-other-tenant", "partner", source="entra-signins") == 1
    assert _data(root)["evidence"][1]["allow_other_tenant_unused"] == "the records name no organization tenant"
