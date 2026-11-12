"""``valkyrie-ir m365 inspect FILE``: family, shape, collector, the columns or keys mapped, field states, rows,
span and the cap check, without a case, writing nothing and showing no value. Fixtures: synthetic and
schema-derived, from tests/m365_ual_fixtures.py and tests/m365_entra_fixtures.py; none is a capture."""

import os

import pytest

from tests import m365_entra_fixtures as efx
from tests import m365_ual_fixtures as fx
from valkyrie_ir.cli import main


def _write(tmp_path, name, data: bytes):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def _listing(tmp_path):
    return sorted(os.path.relpath(os.path.join(d, f), tmp_path) for d, _, fs in os.walk(tmp_path) for f in fs)


def test_a_ual_csv_is_inspected_without_values_and_without_a_case(tmp_path, capsys):
    p = _write(tmp_path, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(3)))
    before = _listing(tmp_path)
    assert main(["m365", "inspect", str(p)]) == 0
    out = capsys.readouterr().out
    assert "family m365-ual, shape ual.sual_csv (schema-derived), collector search-unifiedauditlog (recognized)" in out
    assert "columns mapped: AuditData, ResultIndex, ResultCount" in out and "_indextime" in out
    assert "3 records" in out and "cap state not_capped" in out and "tenant IDs named by the records: 1" in out
    assert "  user_id: populated 3" in out
    for value in ("jo@contoso.example", "192.0.2.10", fx.TENANT, fx.record_id_of(1)):
        assert value not in out
    assert _listing(tmp_path) == before   # nothing written


def test_a_capped_ual_csv_exits_1(tmp_path, capsys):
    p = _write(tmp_path, "ual.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(2, count=5)))
    assert main(["m365", "inspect", str(p)]) == 1
    io = capsys.readouterr()
    assert "cap state capped" in io.out and "the file is capped" in io.err


def test_a_graph_list_is_inspected_and_its_family_told_by_its_context(tmp_path, capsys):
    p = _write(tmp_path, "da.json", efx.body_bytes(efx.body([efx.audit_v1(0)], resource="directoryAudits")))
    assert main(["m365", "inspect", str(p), "--request", efx.request(resource="directoryAudits")]) == 0
    out = capsys.readouterr().out
    assert "family entra-audit, shape diraudit.graph_v1 (schema-derived), API version v1.0 (odata_context)" in out
    assert "initiatedBy.user.userPrincipalName->initiator_upn" in out and "cap state not_capped" in out
    assert "admin@contoso.example" not in out and "198.51.100.7" not in out


def test_a_sign_in_list_without_a_context_is_told_by_its_time_key(tmp_path, capsys):
    p = _write(tmp_path, "si.json", efx.body_bytes(efx.body([efx.signin_beta(0)], version=None)))
    assert main(["m365", "inspect", str(p)]) == 1
    io = capsys.readouterr()
    assert "family entra-signins, shape signin.graph_beta" in io.out and "(key_set)" in io.out
    assert "enum_mask_possible" in io.err and "a body without @odata.context" in io.err
    assert "jo@contoso.example" not in io.out + io.err


def test_recognized_output_is_reported_and_not_read(tmp_path, capsys):
    p = _write(tmp_path, "Hawk_contoso_20261001_120000/Tenant/RBAC_Changes.csv", b"not read")
    assert main(["m365", "inspect", str(p)]) == 1
    io = capsys.readouterr()
    assert "recognized only: hawk output (MIT license)" in io.out and "nothing is read" in io.out


@pytest.mark.parametrize("data, extra, words", [
    (b"a,b\r\n1,2\r\n", (), "no AuditData column"),
    (b"[1, 2]", (), "not recognized as a Management Activity API content blob"),
    (b'{"value": 1}', (), "not a Graph list response body"),
    (efx.body_bytes(efx.body([{"x": 1}], version=None)), (), "give --source"),
    (efx.body_bytes(efx.body([efx.signin_v1(0)], version=None)), ("--source", "entra-signins"),
     "the API version cannot be told"),
])
def test_a_file_that_cannot_be_read_exits_3(tmp_path, capsys, data, extra, words):
    p = _write(tmp_path, "x.dat", data)
    assert main(["m365", "inspect", str(p), *extra]) == 3
    assert words in capsys.readouterr().err


def test_a_column_name_from_the_evidence_is_escaped(tmp_path, capsys):
    header = fx.SUAL_HEADER + ["evil\u202ename"]
    p = _write(tmp_path, "ual.csv", fx.csv_bytes(header, fx.session(1)))
    assert main(["m365", "inspect", str(p)]) == 0
    out = capsys.readouterr().out
    assert "\u202e" not in out and "evil" in out
