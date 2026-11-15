"""The findings of the M3 review, each fixed in M4 run 1 and each with a test that fails on the code before the fix:
the unique view and empty Ids (A1), numbers jsonread cannot hold (A2, A3), evidence values printed unescaped and
tenant IDs that are not GUIDs (A4), CSV cells over the csv module's default limit (A5), Purview parts above the
largest cap and auditLogQuery counts above the limit (A6), the renamed copy of a recognized file (B1), recognized
names with .gz (B2), unknownFutureValue in enum-typed Graph properties (B3), stored request filters and --part-of
labels (B4, B5), m365 inspect against intake (B6), the Prefer-header member count (B7), a store left by a refused
first intake (B8), and the byte offset and UTF-16 JSON of valkyrie_ir.textio. Fixtures: synthetic and schema-derived
(tests/m365_ual_fixtures.py, tests/m365_entra_fixtures.py, the generator of examples/m365), and the pseudonymized
captures of tests/fixtures/m365/captures, each read as its provenance states."""

import contextlib
import csv
import gzip
import io
import json
import os
import subprocess
from pathlib import Path

import duckdb
import pytest

from tests import m365_entra_fixtures as efx
from tests import m365_ual_fixtures as fx
from valkyrie_ir import jsonread, textio
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import entra, inspect as m365_inspect, recognize, ual
from valkyrie_ir.m365.ual import caps

OTHER = "1a2b3c4d-0000-4000-8000-00000000beef"
CONTROL = "\x1b[31mRED\nFORGED: cap state not_capped"


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _put(root: Path, name: str, data: bytes) -> Path:
    p = root / "evidence" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    p.chmod(0o444)
    return p


def _purview(rows) -> bytes:
    return fx.csv_bytes(fx.PURVIEW_HEADER, [fx.purview_row(ad) for ad in rows])


def _intake(root, path, *extra, source="m365-ual"):
    return main(["intake", str(root), str(path), "--source", source, *extra])


def _entries(root):
    return json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]


def _q(root, sql):
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


# ----- A1: the unique view ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("n", [2, 3])
def test_records_with_an_empty_id_are_never_merged(tmp_path, capsys, n):
    root = _case(tmp_path)
    p = _put(root, "e.csv", _purview([fx.audit_data(i, Id="") for i in range(n)]))
    assert _intake(root, p, "--shape", "ual.purview_csv") in (0, 1)
    assert _q(root, "SELECT count(*) FROM m365_ual") == [(n,)]
    assert _q(root, "SELECT ual_id, copies FROM m365_ual_unique ORDER BY ordinal") == [(None, 1)] * n
    assert _entries(root)[-1]["field_states"]["id"] == {"empty": n}
    assert main(["verify", str(root)]) == 0


def test_records_with_a_damaged_id_are_never_merged(tmp_path, capsys):
    root = _case(tmp_path)
    p = _put(root, "d.csv", _purview([fx.audit_data(i, Id="System.Object[]") for i in range(2)]))
    assert _intake(root, p, "--shape", "ual.purview_csv") in (0, 1)
    assert _q(root, "SELECT ual_id, copies FROM m365_ual_unique") == [(None, 1), (None, 1)]
    assert _entries(root)[-1]["field_states"]["id"] == {"serialization_damaged": 2}


def test_two_tenants_that_share_an_id_are_not_merged(tmp_path, capsys):
    root = _case(tmp_path)
    a = _put(root, "a.csv", _purview([fx.audit_data(1)]))
    b = _put(root, "b.csv", _purview([fx.audit_data(1, OrganizationId=OTHER)]))
    assert _intake(root, a, "--shape", "ual.purview_csv") in (0, 1)
    assert _intake(root, b, "--shape", "ual.purview_csv", "--allow-other-tenant", "guest activity") in (0, 1)
    rows = _q(root, "SELECT organization_id, ual_id, copies FROM m365_ual_unique ORDER BY organization_id")
    assert [(r[0], r[2]) for r in rows] == [(OTHER, 1), (fx.TENANT, 1)] and rows[0][1] == rows[1][1]


# ----- A2 and A3: numbers jsonread cannot hold -------------------------------------------------------------------

BIG = "9" * 5000


@pytest.mark.parametrize("text,kind", [("1e400", "non_finite_number"), ("-1e400", "non_finite_number"),
                                       ('{"a": [1, 2e999]}', "non_finite_number"), (BIG, "integer_too_long"),
                                       ('{"a": -' + BIG + "}", "integer_too_long")])
def test_parse_value_refuses_numbers_it_cannot_hold_with_their_kind(text, kind):
    with pytest.raises(jsonread.JsonError) as e:
        jsonread.parse_value(text)
    assert e.value.kind == kind and kind in jsonread.ERROR_KINDS
    assert jsonread.parse_value("9" * jsonread.MAX_INT_DIGITS) == int("9" * jsonread.MAX_INT_DIGITS)
    assert jsonread.parse_value("1.5e308") == 1.5e308


def test_read_lines_counts_such_lines_and_read_document_refuses_the_document():
    res = jsonread.read_lines(["1e400\n", '{"a": 1}\n', BIG + "\n"])
    assert [(r.line, r.kind) for r in res.rejects] == [(1, "non_finite_number"), (3, "integer_too_long")]
    assert [r.value for r in res.records] == [{"a": 1}]
    for doc in ("[1, 1e400]", "[" + BIG + "]"):
        with pytest.raises(jsonread.DocumentError):
            jsonread.read_document(doc)


@pytest.mark.parametrize("number", ["1e400", BIG])
def test_an_audit_data_cell_with_such_a_number_is_unparseable_and_its_record_kept(tmp_path, capsys, number):
    root = _case(tmp_path)
    cell = json.dumps(fx.audit_data(1)).replace('"Version": 1', '"Version": ' + number)
    rows = [fx.purview_row(fx.audit_data(0)), fx.purview_row(None, text=cell)]
    rows[1].update(CreationDate="x", UserIds="", Operations="")
    p = _put(root, "n.csv", fx.csv_bytes(fx.PURVIEW_HEADER, rows))
    assert _intake(root, p, "--shape", "ual.purview_csv") == 1
    e = _entries(root)[-1]
    assert e["records_parsed"] == 2 and e["records_audit_data_not_read"] == 1
    assert e["field_states"]["audit_data"] == {"populated": 1, "unparseable": 1}
    assert _q(root, "SELECT count(*) FROM m365_ual WHERE CAST(audit_data AS VARCHAR) LIKE '%Infinity%'") == [(0,)]
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("number", ["1e400", BIG])
def test_json_shapes_with_such_a_number_are_refused_with_the_reason_not_a_crash(tmp_path, capsys, number):
    root = _case(tmp_path)
    blob = fx.mgmt_bytes([fx.audit_data(0)]).replace(b'"Version": 1', b'"Version": ' + number.encode())
    graph_body = efx.body_bytes(efx.body([efx.signin_v1(0)])).replace(b'"errorCode": 0',
                                                                       b'"errorCode": ' + number.encode())
    for name, data, source in (("blob.json", blob, "m365-ual"), ("list.json", graph_body, "entra-signins")):
        p = _put(root, name, data)
        rc = _intake(root, p, source=source)
        err = capsys.readouterr().err
        assert rc == 3 and "unexpected" not in err and "Nothing was changed" in err, err
    records = _put(root, "records.json", json.dumps(fx.records_body([fx.audit_log_record(0)])).encode())
    qo = json.dumps(fx.query_object()).replace('"recordCountLimit": 1000000', '"recordCountLimit": ' + number)
    q = _put(root, "records.query.json", qo.encode())
    rc = _intake(root, records, "--query-object", str(q), "--request", fx.records_request())
    err = capsys.readouterr().err
    assert rc == 3 and "--query-object" in err and "unexpected" not in err, err
    assert _entries(root) == []


@pytest.mark.parametrize("digits", [25, 5000])
def test_whole_number_cells_too_long_for_their_column_are_unparseable_not_a_failed_intake(tmp_path, capsys, digits):
    root = _case(tmp_path)
    rows = fx.session(2)
    rows[0]["ResultIndex"] = "9" * digits
    p = _put(root, "u.csv", fx.csv_bytes(fx.SUAL_HEADER, rows))
    assert _intake(root, p) == 1
    e = _entries(root)[-1]
    assert e["records_parsed"] == 2 and e["field_states"]["result_index"] == {"populated": 1, "unparseable": 1}
    g = _put(root, "s.json", efx.body_bytes(efx.body([efx.signin_v1(0, status={"errorCode": int("9" * min(digits,
                                                                                                      25))})])))
    assert _intake(root, g, source="entra-signins") == 1
    e = _entries(root)[-1]
    assert e["records_parsed"] == 1 and e["field_states"]["status_error_code"] == {"unparseable": 1}
    assert main(["verify", str(root)]) == 0


# ----- A4: values from the evidence in what intake and inspect print ---------------------------------------------

def _no_control(text: str) -> bool:
    return not any(c not in "\n" and not c.isprintable() for c in text) and "\nFORGED" not in text \
        and not any(line.startswith("FORGED") for line in text.splitlines())


def test_no_control_character_from_the_evidence_reaches_stdout_or_stderr(tmp_path, capsys):
    root = _case(tmp_path)
    files = []
    ual_rows = [fx.sual_row(fx.audit_data(0, OrganizationId="t" + CONTROL), 1, 1)]
    files.append((_put(root, "u.csv", fx.csv_bytes(fx.SUAL_HEADER, ual_rows)), "m365-ual", []))
    qid = "q" + CONTROL.replace("\n", "\x1b")
    body = {"@odata.context": f"{fx.GRAPH}/v1.0/$metadata#security/auditLog/queries('{qid}')/records",
            "value": [fx.audit_log_record(1, organizationId="o" + CONTROL)]}
    qo = fx.query_object(query_id=qid, status="succeeded" + CONTROL)
    files.append((_put(root, "r.json", json.dumps(body).encode()), "m365-ual",
                  ["--query-object", str(_put(root, "r.query.json", json.dumps(qo).encode()))]))
    beta = efx.body([efx.signin_beta(0, homeTenantId="h" + CONTROL, resourceTenantId="r" + CONTROL)], version="beta")
    files.append((_put(root, "s.json", efx.body_bytes(beta)), "entra-signins", []))
    pv = _purview([fx.audit_data(2, OrganizationId="p" + CONTROL, Operation="op" + CONTROL)])
    files.append((_put(root, "p.csv", pv), "m365-ual", ["--shape", "ual.purview_csv"]))
    blob = fx.mgmt_bytes([fx.audit_data(3, OrganizationId="m" + CONTROL, UserId="u" + CONTROL)])
    files.append((_put(root, "blob.json", blob), "m365-ual", []))
    audit = efx.body([efx.audit_v1(0, activityDisplayName="a" + CONTROL, result="r" + CONTROL)],
                     resource="directoryAudits")
    files.append((_put(root, "a.json", efx.body_bytes(audit)), "entra-audit", []))
    from tests import m365_trace_fixtures as tfx
    trace_rows = [tfx.row(0, sender_address="s" + CONTROL, Recipient_status="x" + CONTROL + "##y" + CONTROL)]
    files.append((_put(root, "t.csv", tfx.csv_bytes(trace_rows)), "exo-message-trace", []))
    capsys.readouterr()
    for p, source, extra in files:
        rc = _intake(root, p, *extra, source=source)
        out = capsys.readouterr()
        assert rc in (0, 1), out.err
        assert _no_control(out.out) and _no_control(out.err), (p.name, out.out, out.err)
        rc = main(["m365", "inspect", str(p), *extra])
        out = capsys.readouterr()
        assert rc in (0, 1, 3)
        assert _no_control(out.out) and _no_control(out.err), (p.name, out.out, out.err)
    # no OrganizationId above is a GUID, so none became the case's tenant, and declare has nothing to show
    data = json.loads((root / "case.json").read_text())
    assert data["evidence"][0]["tenant_ids"] == [] and data["evidence"][0]["tenant_id"] is None
    assert main(["m365", "declare", str(root), "--tenant-id", fx.TENANT]) in (0, 1)
    out = capsys.readouterr()
    assert _no_control(out.out) and _no_control(out.err)


def test_an_organization_id_that_is_not_a_guid_is_no_tenant_id(tmp_path, capsys):
    root = _case(tmp_path)
    p = _put(root, "u.csv", fx.csv_bytes(fx.SUAL_HEADER, [fx.sual_row(fx.audit_data(0, OrganizationId="contoso"), 1,
                                                                       2),
                                                           fx.sual_row(fx.audit_data(1), 2, 2)]))
    assert _intake(root, p) == 1
    e = _entries(root)[-1]
    assert e["tenant_ids"] == [fx.TENANT] and e["tenant_id"] == fx.TENANT
    assert e["tenant_ids_not_read"] == 1 and e["field_states"]["organization_id"] == {"populated": 1,
                                                                                     "unparseable": 1}
    assert "not a GUID" in capsys.readouterr().err
    assert _q(root, "SELECT organization_id FROM m365_ual ORDER BY ordinal") == [("contoso",), (fx.TENANT,)]
    assert main(["verify", str(root)]) == 0


# ----- A5: long CSV cells ------------------------------------------------------------------------------------------

def test_a_cell_over_the_csv_default_limit_is_read_and_the_limit_restored(tmp_path, capsys):
    root = _case(tmp_path)
    before = csv.field_size_limit()
    p = _put(root, "big.csv", _purview([fx.audit_data(1, Pad="A" * 140_000)]))
    assert _intake(root, p, "--shape", "ual.purview_csv") in (0, 1)
    assert _entries(root)[-1]["records_parsed"] == 1
    assert csv.field_size_limit() == before
    assert main(["verify", str(root)]) == 0


def test_a_cell_over_the_reader_limit_is_refused_with_its_own_reason(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(ual, "MAX_CELL_CHARS", 1000)
    root = _case(tmp_path)
    p = _put(root, "big.csv", _purview([fx.audit_data(1, Pad="A" * 2000)]))
    assert _intake(root, p, "--shape", "ual.purview_csv") == 3
    err = capsys.readouterr().err
    assert "line 2: a cell is longer than 1,000 characters" in err and "not a CSV line" not in err


# ----- A6: counts above the largest cap -----------------------------------------------------------------------------

def test_a_purview_part_above_the_largest_cap_is_not_evaluable():
    r = caps.decide("ual.purview_csv", [caps.Part(rows=1_000_001)])
    assert r["cap_state"] == "not_evaluable" and "more rows than one export can hold" in r["cap_basis"][0]
    assert caps.decide("ual.purview_csv", [caps.Part(rows=1_000_000)])["cap_state"] == "capped"
    assert caps.decide("ual.purview_csv", [caps.Part(rows=999_999)])["cap_state"] == "not_capped"


def test_auditlogquery_records_above_the_limit_are_capped():
    from valkyrie_ir.m365 import graph
    page = graph.Page(1, 1, [], context="x")
    req = graph.parse_request(fx.records_request())
    q = {"status": "succeeded", "is_record_count_limit_exceeded": False, "record_count_limit": None}
    r = caps.decide_query([page], 1_000_001, request=req, part_of=None, query=q, query_ids=[fx.QUERY_ID])
    assert r["cap_state"] == "capped" and "at least the record-count limit" in r["cap_basis"][0]


# ----- B1, B2: recognized files -----------------------------------------------------------------------------------

DFIR_NAME = "UnifiedAuditLog_contoso_2025-01-01_10-00-00.json"


def test_the_renamed_copy_of_a_recognized_file_is_read_as_its_message_advises(tmp_path, capsys):
    root = _case(tmp_path)
    data = fx.csv_bytes(fx.SUAL_HEADER, fx.session(3))
    f = _put(root, DFIR_NAME, data)
    assert _intake(root, f) == 1
    assert "intake a copy under another name" in capsys.readouterr().err
    g = _put(root, "renamed.csv", data)
    assert _intake(root, g) in (0, 1)
    out = capsys.readouterr()
    first, second = _entries(root)
    assert first["role"] == "recognized" and second["role"] == "parsed" and second["records_parsed"] == 3
    assert second["same_content_as"] == first["evidence_id"]
    assert f"the same content as evidence {first['evidence_id']}" in out.err
    h = _put(root, "third.csv", data)   # a parsed copy now holds the content: a third copy is a duplicate
    assert _intake(root, h) == 3
    assert "already in the case as evidence 2" in capsys.readouterr().err
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("name,siblings", [(DFIR_NAME + ".gz", ()), ("Hawk.log.gz", ()),
                                           ("_Investigate_Risky_Users.csv.gz", ()),
                                           ("MailItemsAccessed.csv.gz", ("Hawk.log.gz",))])
def test_names_with_a_trailing_gz_are_recognized_as_the_names_they_hold(name, siblings):
    assert recognize.recognize(name, frozenset(s.lower() for s in siblings)) is not None
    assert recognize.recognize("MailItemsAccessed.csv.gz") is None
    assert recognize.generic_hawk_name("MailItemsAccessed.csv.gz") is not None


def test_a_gz_dfir_file_is_recognized_at_intake(tmp_path, capsys):
    root = _case(tmp_path)
    p = _put(root, DFIR_NAME + ".gz", gzip.compress(fx.mgmt_bytes([fx.audit_data(i) for i in range(3)])))
    assert _intake(root, p) == 1
    assert _entries(root)[-1]["role"] == "recognized"


# ----- B3: unknownFutureValue in enum-typed properties ------------------------------------------------------------

@pytest.mark.parametrize("prefer", ["yes", "no", "unknown"])
def test_unknown_future_value_in_an_enum_typed_property_is_a_placeholder(prefer):
    beta = entra.SHAPES_BY_NAME["signin.graph_beta"]
    rec = efx.signin_beta(0, riskState="unknownFutureValue", conditionalAccessStatus="unknownFutureValue",
                          userType="unknownFutureValue", originalTransferMethod="unknownFutureValue")
    st = entra.derive(rec, beta, "x", prefer).states
    for f in ("risk_state", "conditional_access_status", "user_type", "original_transfer_method"):
        assert st[f] == "vendor_placeholder", (f, st[f])
    if prefer != "yes":   # the evolvable-enum rule is kept as it is
        assert entra.derive(efx.signin_beta(0, riskDetail="unknownFutureValue"), beta, "x", prefer
                            ).states["risk_detail"] == "enum_mask_possible"
    v1 = entra.SHAPES_BY_NAME["signin.graph_v1"]
    assert entra.derive(efx.signin_v1(0, riskState="unknownFutureValue"), v1, "x", prefer
                        ).states["risk_state"] == "vendor_placeholder"
    for name in ("diraudit.graph_v1", "diraudit.graph_beta"):
        sh = entra.SHAPES_BY_NAME[name]
        assert entra.derive(efx.audit_beta(0, result="unknownFutureValue"), sh, "x", prefer
                            ).states["result"] == "vendor_placeholder"
    assert entra.derive(efx.signin_v1(0), v1, "x", prefer).states["risk_state"] == "populated"


def test_the_enum_properties_are_those_of_the_schemas():
    for (resource, version), props in entra.ENUM_PROPERTIES.items():
        assert props <= entra.KEYS[(resource, version)]
    assert "userType" in entra.ENUM_PROPERTIES[("signIn", "beta")]
    assert "userType" not in entra.ENUM_PROPERTIES[("signIn", "v1.0")]


# ----- B4, B5: stored filters and labels --------------------------------------------------------------------------

def test_request_filters_and_part_of_labels_are_stored_with_addresses_masked(tmp_path, capsys):
    root = _case(tmp_path)
    g = _put(root, "list.json", efx.body_bytes(efx.body([efx.signin_v1(0)])))
    req = efx.request(query="?$filter=userPrincipalName eq 'alice@contoso.example'")
    assert _intake(root, g, "--request", req, "--filter", "upn eq bob@contoso.example", "--part-of",
                   "carol@contoso.example export", source="entra-signins") in (0, 1)
    e = _entries(root)[-1]
    text = json.dumps(e["filter_scope"]) + json.dumps(e["part_of"])
    assert "@contoso" not in text and "<email>" in e["part_of"]
    audit = (root / "logs" / "valkyrie-audit.jsonl").read_text()
    assert "carol@" not in audit and "alice@" not in audit
    h = _put(root, "list2.json", efx.body_bytes(efx.body([efx.signin_v1(1)])))
    assert _intake(root, h, "--request", req, source="entra-signins") in (0, 1)
    assert "alice@" not in json.dumps(_entries(root)[-1]["filter_scope"])
    u = _put(root, "u.csv", fx.csv_bytes(fx.SUAL_HEADER, fx.session(2)))
    assert _intake(root, u, "--part-of", "dave@contoso.example slice") in (0, 1)
    assert "dave@" not in json.dumps(_entries(root)[-1]) and "dave@" not in (
        root / "logs" / "valkyrie-audit.jsonl").read_text()


# ----- B6: m365 inspect against intake ----------------------------------------------------------------------------

def test_inspect_recognizes_a_bare_name_in_a_hawk_folder(tmp_path, capsys, monkeypatch):
    folder = tmp_path / "Hawk_contoso_20250101_101010"
    folder.mkdir()
    (folder / "RBAC_Changes.csv").write_bytes(fx.csv_bytes(fx.SUAL_HEADER, fx.session(2)))
    monkeypatch.chdir(folder)
    assert main(["m365", "inspect", "RBAC_Changes.csv"]) == 1
    assert "recognized only: hawk output" in capsys.readouterr().out


@pytest.mark.parametrize("extra", [["--shape", "nonsense"], ["--source", "m365-ual", "--prefer-header", "yes"],
                                   ["--source", "entra-audit", "--shape", "signin.graph_v1"],
                                   ["--request", "POST https://graph.microsoft.com/v1.0/auditLogs/signIns"]])
def test_inspect_refuses_the_options_intake_refuses_with_the_same_exit(tmp_path, capsys, extra):
    root = _case(tmp_path)
    p = _put(root, "list.json", efx.body_bytes(efx.body([efx.signin_v1(0)])))
    rc_inspect = main(["m365", "inspect", str(p), *extra])
    err_inspect = capsys.readouterr().err
    source = extra[extra.index("--source") + 1] if "--source" in extra else "entra-signins"
    rest = [x for i, x in enumerate(extra) if x != "--source" and (i == 0 or extra[i - 1] != "--source")]
    rc_intake = _intake(root, p, *rest, source=source)
    capsys.readouterr()
    assert rc_inspect == rc_intake == 3, (rc_inspect, rc_intake, err_inspect)
    assert "unexpected" not in err_inspect


def test_inspect_tells_the_family_when_the_first_4096_bytes_cut_a_character(tmp_path, capsys):
    for k in range(4):
        rec = efx.signin_v1(0, userDisplayName="a" * k + "ë" * 3000)
        raw = json.dumps(efx.body([rec]), ensure_ascii=False, indent=2).encode()
        try:
            raw[:4096].decode("utf-8")
        except UnicodeDecodeError:
            break
    else:
        pytest.fail("no layout cuts a character at byte 4096")
    p = tmp_path / "list.json"
    p.write_bytes(raw)
    assert main(["m365", "inspect", str(p)]) == 1
    assert "family entra-signins" in capsys.readouterr().out


def _inspect_outcome(path: Path, argv: list):
    opts = {"source": None, "shape": None, "prefer_header": None, "request": None, "query_object": None,
            "command": None}
    for k in opts:
        flag = "--" + k.replace("_", "-")
        if flag in argv:
            opts[k] = argv[argv.index(flag) + 1]
    try:
        lines, _w, _rc = m365_inspect.inspect(path, **opts)
    except m365_inspect.InspectError:
        return "refused"
    if lines[0].startswith("recognized only"):
        return "recognized"
    return lines[0].split("shape ", 1)[1].split(" ", 1)[0]


def _intake_outcome(entry):
    if entry is None:
        return "refused"
    return "recognized" if entry["role"] == "recognized" else entry["shape"]


@pytest.fixture(scope="module")
def generated(tmp_path_factory) -> Path:
    import sys
    out = tmp_path_factory.mktemp("gen") / "bundles"
    gen = Path(__file__).resolve().parent.parent / "examples" / "m365" / "make_synthetic_tenant.py"
    proc = subprocess.run([sys.executable, "-I", str(gen), str(out), "--profile", "all", "--defects"],
                          capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr
    return out


def test_inspect_and_intake_agree_on_every_generator_bundle_and_capture(generated, tmp_path, capsys):
    cases = []
    for gt in sorted(generated.rglob("GROUND_TRUTH.json")):
        truth = json.loads(gt.read_text())
        for f in truth["files"]:
            argv = list(f["intake"])
            if "--query-object" in argv:
                i = argv.index("--query-object") + 1
                argv[i] = str(gt.parent / argv[i])
            cases.append((gt.parent / f["path"], argv, f["expect"]))
    caps_dir = Path(__file__).resolve().parent / "fixtures" / "m365" / "captures"
    for p in sorted(caps_dir.rglob("*")):
        if p.is_file() and p.name not in ("provenance.json", "README.md"):
            for source in ("m365-ual", "entra-signins", "entra-audit", "exo-message-trace"):
                cases.append((p, ["--source", source], {}))
    seen, family_seen = 0, set()
    for k, (path, argv, expect) in enumerate(cases):
        if "skipped" in expect or "tenant" in str(expect.get("refused", "")):
            continue   # what the case holds decides these, not the file
        root = tmp_path / f"c{k}"
        assert main(["case", "init", str(root)]) == 0
        q = root / "evidence" / path.relative_to(path.anchor)
        q.parent.mkdir(parents=True, exist_ok=True)
        q.write_bytes(path.read_bytes())
        for s in path.parent.iterdir():   # the names next to the file count for recognition
            t = q.parent / s.name
            if s.is_file() and not t.exists():
                t.write_bytes(s.read_bytes())
        argv = [str(q.parent / Path(a).name) if a.startswith(str(path.parent)) else a for a in argv]
        before = len(_entries(root))
        capsys.readouterr()
        main(["intake", str(root), str(q), *argv])
        after = _entries(root)
        entry = after[-1] if len(after) > before else None
        if entry is None and "tenant" in capsys.readouterr().err:
            continue   # the tenant check reads the case, which inspect does not have
        if "--source" in argv:
            got = _inspect_outcome(q, argv)
        else:
            got = _inspect_outcome(q, argv + ["--source", "m365-ual"])
        capsys.readouterr()
        assert got == _intake_outcome(entry), (str(path), argv, got, _intake_outcome(entry))
        if entry is not None and entry["role"] == "parsed":   # without --source, inspect tells the family itself
            i = argv.index("--source")
            bare = argv[:i] + argv[i + 2:]
            assert _inspect_outcome(q, bare) == entry["shape"], (str(path), bare)
            family_seen.add(entry["source_type"])
        seen += 1
    assert seen > 30 and family_seen == {"m365-ual", "entra-signins", "entra-audit", "exo-message-trace",
                                         "m365-snapshot"}


# ----- B7: the Prefer-header member count ---------------------------------------------------------------------------

def test_the_header_member_count_counts_records_not_values(tmp_path, capsys):
    root = _case(tmp_path)
    members = {}
    for e in entra.evolvable("beta", "signIn").items():
        if e[1][1]:
            members[e[0]] = e[1][1][0]
    assert len(members) >= 2
    rec = efx.signin_beta(0, **members)
    p = _put(root, "s.json", efx.body_bytes(efx.body([rec, efx.signin_beta(1)], version="beta")))
    assert _intake(root, p, "--prefer-header", "no", source="entra-signins") == 1
    assert _entries(root)[-1]["enum_members_needing_header"] == 1
    assert "1 record(s) hold an enum member" in capsys.readouterr().err


# ----- B8: a refused first intake ---------------------------------------------------------------------------------

@pytest.mark.parametrize("source,data", [("entra-signins", b"[1]"), ("m365-ual", b"x\r\n"), ("ip-intel", b"bad\n"),
                                         ("exo-message-trace", b"a,b\r\n1,2\r\n")])
def test_a_refused_first_intake_leaves_no_store(tmp_path, capsys, source, data):
    root = _case(tmp_path)
    p = _put(root, "bad", data)
    assert _intake(root, p, source=source) == 3
    assert not Case.open(root).db_path.exists()
    assert main(["verify", str(root)]) == 0
    reader = os.environ.get("VALKYRIE_EARLIER_READER")
    if reader:
        proc = subprocess.run([reader, "verify", str(root)], capture_output=True, text=True, timeout=300)
        assert proc.returncode == 0, proc.stderr


# ----- textio: the byte offset of a decode error, and UTF-16 JSON ------------------------------------------------

def test_the_offset_counts_from_the_byte_held_back_from_the_previous_chunk():
    # the first chunk ends inside a character: the decoder holds that byte back, and the bad byte is at offset 6
    with pytest.raises(textio.TextError) as e:
        list(textio.decode_lines([b"abcd\xc3", b"\xa9\xff rest"]))
    assert "offset 6" in str(e.value)
    with pytest.raises(textio.TextError) as e:
        list(textio.decode_lines([b"abcd", b"\xff"]))
    assert "offset 4" in str(e.value)


def test_json_after_a_utf16_mark_is_read_as_json(tmp_path, capsys):
    root = _case(tmp_path)
    text = fx.mgmt_bytes([fx.audit_data(i) for i in range(2)]).decode()
    p = _put(root, "blob.json", b"\xff\xfe" + text.encode("utf-16-le"))
    assert _intake(root, p) == 1
    e = _entries(root)[-1]
    assert e["shape"] == "ual.mgmt_api_json" and e["records_parsed"] == 2 and e["encoding"] == "utf-16-le"
    assert main(["verify", str(root)]) == 0
    with contextlib.redirect_stdout(io.StringIO()):
        assert main(["m365", "inspect", str(p)]) == 1
