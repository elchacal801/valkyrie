"""The exit check of milestone M4 (.v030-design/DESIGN.md section 11.2), stated directly: each shape of the design's
section 5.1 parses or is refused with a reason, and the absence of UAL record type 28 without a license snapshot is
"not evaluable" [B4] (Q19).

Fixtures: SCHEMA-DERIVED (tests/m365_ual_fixtures.py, tests/m365_entra_fixtures.py, tests/m365_trace_fixtures.py,
tests/m365_snapshot_fixtures.py say from which pages); none is a capture.
"""

import json

import duckdb
import pytest

from tests import m365_entra_fixtures as efx
from tests import m365_snapshot_fixtures as sfx
from tests import m365_trace_fixtures as tfx
from tests import m365_ual_fixtures as ufx
from valkyrie_ir import coverage, registry
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.knowledge import dated
from valkyrie_ir.m365 import licenses

# The shapes of design section 5.1, by --source
DESIGN_SHAPES = {
    "m365-ual": ("ual.purview_csv", "ual.sual_csv", "ual.sual_json", "ual.auditlogquery_json", "ual.mgmt_api_json",
                 "ual.mes_csv", "ual.mes_json"),
    "entra-signins": ("signin.portal_csv", "signin.portal_json", "signin.graph_v1", "signin.graph_beta", "signin.mes"),
    "entra-audit": ("diraudit.portal_csv", "diraudit.portal_json", "diraudit.graph_v1", "diraudit.graph_beta",
                    "diraudit.mes"),
    "exo-message-trace": ("trace.v2_csv", "trace.detail_v2_csv", "trace.eac_summary_csv", "trace.eac_enhanced_csv",
                          "trace.eac_extended_csv"),
    "m365-snapshot": ("snapshot.graph_json", "snapshot.powershell_json", "snapshot.powershell_csv"),
}


def _sample(shape: str):
    """(file bytes, intake arguments) of a schema-derived file of a shape that has a parser."""
    one = [ufx.audit_data(1), ufx.audit_data(2)]
    if shape == "ual.sual_csv":
        return ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(2)), []
    if shape == "ual.purview_csv":
        return ufx.csv_bytes(ufx.PURVIEW_HEADER, [ufx.purview_row(r) for r in one]), ["--shape", shape]
    if shape == "ual.mgmt_api_json":
        return ufx.mgmt_bytes(one), []
    if shape == "ual.auditlogquery_json":
        return json.dumps(ufx.records_body([ufx.audit_log_record(1)])).encode(), []
    if shape.startswith(("signin.graph", "diraudit.graph")):
        v = "v1.0" if shape.endswith("v1") else "beta"
        res = "signIns" if shape.startswith("signin") else "directoryAudits"
        rec = {("signIns", "v1.0"): efx.signin_v1, ("signIns", "beta"): efx.signin_beta,
               ("directoryAudits", "v1.0"): efx.audit_v1, ("directoryAudits", "beta"): efx.audit_beta}[(res, v)]
        return (efx.body_bytes(efx.body([rec(1)], version=v, resource=res)),
                ["--request", efx.request(v, res), "--prefer-header", "yes"])
    if shape == "trace.eac_enhanced_csv":
        return tfx.csv_bytes(tfx.rows(3)), []
    if shape == "snapshot.graph_json":
        return sfx.body("subscribedSkus", [sfx.sku(sfx.SPB)]), ["--request", sfx.request("subscribedSkus"),
                                                                "--collected-utc", "2026-11-02T10:00:00Z"]
    if shape == "snapshot.powershell_json":
        return b'{"UnifiedAuditLogIngestionEnabled": true}', ["--command", sfx.AALC, "--collected-utc",
                                                               "2026-11-02T10:00:00Z"]
    if shape == "snapshot.powershell_csv":
        return sfx.csv_bytes([sfx.mailbox(1)]), ["--command", sfx.MAILBOX_ALL, "--collected-utc",
                                                 "2026-11-02T10:00:00Z"]
    raise KeyError(shape)


def _status(shape: str) -> str:
    for e in dated.m365("shapes").entries:
        if e.get("shape") == shape:
            return e["status"]
    return "no_parser"


def test_the_design_shapes_are_the_registered_ones_and_those_without_a_parser():
    for source, shapes in DESIGN_SHAPES.items():
        st = registry.source_type(source)
        assert st is not None, source
        parsed = {s for s in shapes if _status(s) != "no_parser"}
        assert set(st.shapes) == parsed, source


@pytest.mark.parametrize("source,shape", [(s, x) for s, xs in DESIGN_SHAPES.items() for x in xs])
def test_each_shape_parses_or_is_refused_with_a_reason(tmp_path, capsys, source, shape):
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    f = root / "evidence" / "file"
    if _status(shape) == "no_parser":
        f.write_bytes(b"AuditData\r\n{}\r\n")
        f.chmod(0o444)
        capsys.readouterr()
        assert main(["intake", str(root), str(f), "--source", source, "--shape", shape,
                     *(["--collected-utc", "2026-11-02T10:00:00Z"] if source == "m365-snapshot" else [])]) == 3
        err = capsys.readouterr().err
        assert "no parser" in err and shape in err   # refused, with the reason
        assert json.loads((root / "case.json").read_text())["evidence"] == []
        return
    data, args = _sample(shape)
    f.write_bytes(data)
    f.chmod(0o444)
    assert main(["intake", str(root), str(f), "--source", source, *args]) in (0, 1)
    (e,) = json.loads((root / "case.json").read_text())["evidence"]
    assert e["shape"] == shape and e["records_parsed"] >= 1 and e["shape_status"] == "schema-derived"
    assert main(["verify", str(root)]) == 0


def test_type_28_absence_without_a_license_snapshot_is_not_evaluable(tmp_path):
    """A case with an uncapped UAL export and no record of type 28 and no license snapshot: the absence of type 28
    is not evaluable, and an empty query over its coverage cell answers with the cell's code, never 'none found'."""
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    f = root / "evidence" / "ual.csv"
    f.write_bytes(ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(5)))
    f.chmod(0o444)
    assert main(["intake", str(root), str(f), "--source", "m365-ual"]) in (0, 1)
    c = Case.open(root)
    (e,) = c.data["evidence"]
    assert e["cap_state"] == "not_capped"
    con = duckdb.connect(str(c.db_path), read_only=True)
    try:
        st, present = licenses.state(c, con), licenses.present_types(con)
    finally:
        con.close()
    assert st == {} and 28 not in present
    dfo = licenses.defender(st)
    assert licenses.absence(28, dfo)["answer"] == "not_evaluable"
    win = coverage.Window(e["observed_first_utc"], e["observed_last_utc"], "earliest_requested_start",
                          "latest_collected_utc")
    scope = coverage.Scope("ual", e["collector"], "security.rt28")
    rule = coverage.Rule("m4-exit", files=(coverage.FileSpan(scope, win.start, win.end, e["evidence_id"]),),
                         findings=tuple(licenses.coverage_findings(win, dfo, present, path=e["collector"])))
    cells = [x for x in coverage.combine([rule], win) if x["record_class"] == "security.rt28"]
    assert cells and {x["code"] for x in cells} == {"recording_not_established"}
    answer = coverage.query_answer(cells[0], 0)
    assert answer["answer"] == "recording_not_established" and answer["text"].startswith("not evaluable")
