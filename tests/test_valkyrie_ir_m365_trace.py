"""``--source exo-message-trace`` (valkyrie_ir.m365.trace): the EAC Enhanced summary report read as its page lists
its columns; the four shapes without a parser refused with their reasons; the time model of origin_timestamp; the
recipients of Recipient_status; the identity observations, kept out of what intake prints and the manifest; a defect
fixture for each cap and signal (100,000 rows, more rows than one report, the 800 MB file size, joined reports,
--part-of); the rounds of Get-MessageTraceV2 on the cap function; verify, show and inspect. Fixtures: SYNTHETIC,
schema-derived from the modern EAC message trace page (tests/m365_trace_fixtures.py)."""

import gzip
import json
from datetime import datetime, timedelta
from pathlib import Path

import duckdb
import pytest

from tests import m365_trace_fixtures as fx
from valkyrie_ir import registry
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import trace
from valkyrie_ir.m365.trace import caps


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _put(root: Path, name: str, data: bytes) -> Path:
    p = root / "evidence" / name
    p.write_bytes(data)
    p.chmod(0o444)
    return p


def _intake(root, path, *extra):
    return main(["intake", str(root), str(path), "--source", "exo-message-trace", *extra])


def _entries(root):
    return json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]


def _q(root, sql):
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


def test_the_source_type_is_registered_with_its_shapes():
    s = registry.source_type("exo-message-trace")
    assert s is not None and s.pack == "m365" and s.shapes == ("trace.eac_enhanced_csv",)
    assert "assume_tz" in s.uses
    from valkyrie_ir.knowledge import dated
    status = {e["shape"]: e["status"] for e in dated.m365("shapes").entries if e.get("shape", "").startswith("trace.")}
    assert status == {"trace.eac_enhanced_csv": "schema-derived", "trace.v2_csv": "no_parser",
                      "trace.detail_v2_csv": "no_parser", "trace.eac_summary_csv": "no_parser",
                      "trace.eac_extended_csv": "no_parser"}
    assert set(trace.NO_PARSER) | set(trace.SHAPES) == set(trace.ALL_SHAPES)
    cols = next(e for e in dated.m365("shapes").entries if e.get("shape") == trace.ENHANCED)["columns"]
    assert tuple(cols) == trace.ENHANCED_COLUMNS == tuple(fx.HEADER)


def test_an_enhanced_summary_report_is_read_verified_and_shown(tmp_path, capsys):
    root = _case(tmp_path)
    p = _put(root, "trace.csv", fx.csv_bytes(fx.rows(3)))
    assert _intake(root, p, "--collected-utc", "2026-10-02T00:00:00Z") == 0
    io = capsys.readouterr()
    e = _entries(root)[-1]
    assert e["shape"] == "trace.eac_enhanced_csv" and e["collector"] == "eac" and e["collector_basis"] == "recognized"
    assert e["shape_status"] == "schema-derived" and e["records_parsed"] == 3 and e["records_rejected"] == 0
    assert e["observed_first_utc"] == "2026-10-01T08:00:00Z" and e["observed_last_utc"] == "2026-10-01T08:02:00Z"
    assert e["cap_state"] == "not_capped" and e["tenant_ids"] == [] and e["identity_observations"] == 6
    assert e["columns_missing"] == [] and e["time_zone"]["records"] == 0
    assert e["field_states"]["connector_id"] == {"absent_or_empty": 3}
    # addresses are stored, never printed or recorded in the manifest
    for text in (io.out, io.err, json.dumps(e), (root / "logs" / "valkyrie-audit.jsonl").read_text()):
        assert fx.SENDER not in text and fx.RECIPIENT not in text
    assert _q(root, "SELECT key_type, role, subject, count(*) FROM m365_identity_obs GROUP BY ALL ORDER BY 2") == [
        ("smtp_address", "recipient", "recipient[0]", 3), ("smtp_address", "sender", "sender", 3)]
    rows = _q(root, "SELECT message_trace_id, recipient_address, status, recipient_count, from_ip, direction, "
                    "total_bytes, ts_role, ts_basis, ts_assumed_tz FROM m365_trace ORDER BY ordinal")
    assert rows[0] == ("1341ac7b13fb42ab4d4408cf00000000", fx.RECIPIENT, "Receive, Send", 1, "192.0.2.10", "Outbound",
                       20480, "occurred", "offset_in_value", False)
    assert main(["verify", str(root)]) == 0
    rid = _q(root, "SELECT record_id FROM m365_trace WHERE ordinal = 1")[0][0]
    capsys.readouterr()
    assert main(["show", str(root), rid]) == 0
    assert f"\"record_id\": \"{rid}\"" in capsys.readouterr().out


def test_gz_and_utf16_and_letter_case_of_the_header(tmp_path, capsys):
    root = _case(tmp_path)
    header = [h.upper() for h in fx.HEADER]
    data = fx.csv_bytes([{k.upper(): v for k, v in fx.row(0).items()}], header=header)
    p = _put(root, "t.csv.gz", gzip.compress(data))
    assert _intake(root, p) == 0
    assert _entries(root)[-1]["records_parsed"] == 1
    q = _put(root, "t16.csv", b"\xff\xfe" + fx.csv_bytes(fx.rows(2)).decode().encode("utf-16-le"))
    assert _intake(root, q) == 0
    assert _entries(root)[-1]["encoding"] == "utf-16-le" and _entries(root)[-1]["records_parsed"] == 2
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("shape", sorted(trace.NO_PARSER))
def test_a_shape_without_a_parser_is_refused_with_its_reason(tmp_path, capsys, shape):
    root = _case(tmp_path)
    p = _put(root, "t.csv", fx.csv_bytes(fx.rows(1)))
    assert _intake(root, p, "--shape", shape) == 3
    err = capsys.readouterr().err
    assert f"--shape {shape}: no parser in this version reads that shape" in err and trace.NO_PARSER[shape][:30] in err
    assert _entries(root) == []


@pytest.mark.parametrize("header,hint", [
    (["Received", "SenderAddress", "RecipientAddress", "Subject", "Status"], False),
    (["date_time_utc", "client_ip", "event_id", "internal_message_id", "recipient_address"], True),
    (["Date", "Sender", "Recipient", "Subject", "Status"], False)])
def test_a_file_that_is_not_an_enhanced_report_is_refused(tmp_path, capsys, header, hint):
    root = _case(tmp_path)
    p = _put(root, "t.csv", fx.csv_bytes([{h: "x" for h in header}], header=header))
    assert _intake(root, p) == 3
    err = capsys.readouterr().err
    assert "not recognized as an EAC Enhanced summary report" in err
    assert ("Extended report's list" in err) == hint
    assert not Case.open(root).db_path.exists()


def test_a_documented_column_the_file_lacks_is_not_in_export(tmp_path, capsys):
    root = _case(tmp_path)
    header = [h for h in fx.HEADER if h not in ("original_client_ip", "delivery_priority")]
    p = _put(root, "t.csv", fx.csv_bytes(fx.rows(2), header=header))
    assert _intake(root, p) == 1
    e = _entries(root)[-1]
    assert e["columns_missing"] == ["original_client_ip", "delivery_priority"]
    assert e["field_states"]["original_client_ip"] == {"not_in_export": 2}
    stated = _put(root, "s.csv", fx.csv_bytes([{"sender_address": fx.SENDER}], header=["sender_address"]))
    assert _intake(root, stated, "--shape", "trace.eac_enhanced_csv") == 1
    e = _entries(root)[-1]
    assert e["collector_basis"] == "stated by analyst, not reproduced" and "stated_by_analyst" in e["qualifiers"]
    assert e["field_states"]["origin_timestamp"] == {"not_in_export": 1}
    assert main(["verify", str(root)]) == 0


def test_the_time_of_a_value_without_an_offset_is_assumed_and_said(tmp_path, capsys):
    root = _case(tmp_path)
    rows = [fx.row(0, origin_timestamp="2026-10-01 10:00:00"), fx.row(1, origin_timestamp="2026-10-01T10:00"),
            fx.row(2, origin_timestamp="10/01/2026 10:00:00 AM"), fx.row(3, origin_timestamp="2026-10-01T10:00:00+02:00")]
    p = _put(root, "t.csv", fx.csv_bytes(rows))
    assert _intake(root, p) == 1
    err = capsys.readouterr().err
    e = _entries(root)[-1]
    assert e["time_zone"]["records"] == 2 and "time_zone_assumed" in e["qualifiers"]
    assert e["field_states"]["origin_timestamp"] == {"populated": 3, "unparseable": 1}
    assert "placed in UTC as if they were UTC" in err
    got = _q(root, "SELECT CAST(ts_utc AS VARCHAR), ts_basis, ts_assumed_tz, ts_precision FROM m365_trace ORDER BY "
                   "ordinal")
    assert got == [("2026-10-01 10:00:00", "assumed", True, "s"), ("2026-10-01 10:00:00", "assumed", True, "minute"),
                   (None, None, None, None), ("2026-10-01 08:00:00", "offset_in_value", False, "s")]
    root2 = tmp_path / "c2"
    assert main(["case", "init", str(root2)]) == 0
    p2 = _put(root2, "t.csv", fx.csv_bytes(rows[:1]))
    assert _intake(root2, p2, "--assume-tz", "Europe/Paris") == 0
    assert _q(root2, "SELECT CAST(ts_utc AS VARCHAR) FROM m365_trace") == [("2026-10-01 08:00:00",)]
    assert _entries(root2)[-1]["time_zone"]["basis"] == "--assume-tz"
    assert main(["verify", str(root2)]) == 0
    p3 = _put(root2, "u.csv", fx.csv_bytes(rows[:1]))
    assert _intake(root2, p3, "--assume-tz", "Not/AZone") == 3


def test_recipient_status_is_split_only_when_it_holds_one_recipient(tmp_path, capsys):
    root = _case(tmp_path)
    rows = [fx.row(0), fx.row(1, Recipient_status=f"{fx.RECIPIENT}##Receive, Deliver;b@fabrikam.example##Receive, "
                                                  f"Fail"), fx.row(2, Recipient_status="no separator")]
    p = _put(root, "t.csv", fx.csv_bytes(rows))
    assert _intake(root, p) == 1
    e = _entries(root)[-1]
    assert e["recipients_not_split"] == 2 and e["identity_observations"] == 4
    assert _q(root, "SELECT recipient_address, recipient_count FROM m365_trace ORDER BY ordinal") == [
        (fx.RECIPIENT, 1), (None, None), (None, None)]


def test_rejected_rows_and_joined_reports(tmp_path, capsys):
    root = _case(tmp_path)
    data = fx.csv_bytes(fx.rows(4), repeat_header_before=(2,)) + b'"only","two"\r\n'
    p = _put(root, "t.csv", data)
    assert _intake(root, p) == 1
    e = _entries(root)[-1]
    assert e["records_rejected"] == 1 and e["header_repeats"] == 1 and e["cap_parts"] == [2, 3]
    assert e["cap_state"] == "not_evaluable" and "2 reports" in e["cap_basis"][0]
    assert main(["verify", str(root)]) == 0


# ----- the caps --------------------------------------------------------------------------------------------------

def test_a_report_of_100000_rows_is_capped_end_to_end(tmp_path, capsys):
    root = _case(tmp_path)
    p = _put(root, "t.csv", fx.csv_bytes(fx.rows(100_000)))
    assert _intake(root, p) == 1
    e = _entries(root)[-1]
    assert e["cap_state"] == "capped" and "eac.enhanced-summary-cap" in e["cap_basis"][0]
    assert "is capped" in capsys.readouterr().err


def test_the_cap_function_over_each_signal():
    assert caps.decide([99_999], 10_000)["cap_state"] == "not_capped"
    assert caps.decide([100_000], 10_000)["cap_state"] == "capped"
    r = caps.decide([100_001], 10_000)
    assert r["cap_state"] == "not_evaluable" and "more than one Enhanced summary report returns" in r["cap_basis"][0]
    r = caps.decide([10], 800_000_000)
    assert r["cap_state"] == "capped" and "800 MB" in r["cap_basis"][0]
    assert caps.decide([10], 799_999_999)["cap_state"] == "not_capped"
    r = caps.decide([5, 6], 1_000)
    assert r["cap_state"] == "not_evaluable" and r["qualifiers"] == ["cap_not_evaluable"]
    assert caps.decide([5, 100_000], 1_000)["cap_state"] == "capped"   # a cap in any part keeps the file capped
    r = caps.decide([5], 1_000, part_of="slice")
    assert r["cap_state"] == "not_evaluable" and "--part-of" in r["cap_basis"][0]
    r = caps.decide([5], 1_000, signature=False)
    assert r["cap_state"] == "not_evaluable" and "only because --shape says so" in r["cap_basis"][0]


def test_the_file_size_cap_is_read_from_the_decoded_bytes(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(caps, "BYTES_PER_MB", 1)   # 800 "MB" become 800 bytes: the wiring, not the size, is tested
    root = _case(tmp_path)
    data = fx.csv_bytes(fx.rows(5))
    assert len(data) > 800
    p = _put(root, "t.csv.gz", gzip.compress(data))
    assert len(p.read_bytes()) < 800   # the compressed size is below the cap, the decoded text above it
    assert _intake(root, p) == 1
    e = _entries(root)[-1]
    assert e["cap_state"] == "capped" and f"{len(data):,} bytes" in e["cap_basis"][0]


def test_a_stated_shape_over_a_header_without_the_signature(tmp_path, capsys):
    root = _case(tmp_path)
    v2 = ["Received", "SenderAddress", "RecipientAddress", "Subject", "Status"]
    p = _put(root, "v2.csv", fx.csv_bytes([{h: "x" for h in v2}], header=v2))
    assert _intake(root, p, "--shape", "trace.eac_enhanced_csv") == 3
    assert "names none of the columns the EAC page lists" in capsys.readouterr().err
    some = ["sender_address", "message_id"]
    q = _put(root, "some.csv", fx.csv_bytes(fx.rows(2), header=some))
    assert _intake(root, q, "--shape", "trace.eac_enhanced_csv") == 1
    e = _entries(root)[-1]
    assert e["cap_state"] == "not_evaluable" and "only because --shape says so" in "; ".join(e["cap_basis"])


def test_the_part_of_option_and_the_options_the_source_type_refuses(tmp_path, capsys):
    root = _case(tmp_path)
    p = _put(root, "t.csv", fx.csv_bytes(fx.rows(2)))
    assert _intake(root, p, "--part-of", "week 1") == 1
    assert _entries(root)[-1]["cap_state"] == "not_evaluable"
    q = _put(root, "u.csv", fx.csv_bytes(fx.rows(2, first=5)))
    for extra in (["--allow-other-tenant", "x"], ["--prefer-header", "yes"], ["--high-completeness", "yes"]):
        assert _intake(root, q, *extra) == 3
        assert "does not apply to --source exo-message-trace" in capsys.readouterr().err


def test_an_smtp_address_never_merges_with_a_upn_of_the_same_text():
    from valkyrie_ir import identity
    O = identity.Observation
    res = identity.resolve_observations([
        O("m365_trace", "t1", "sender_address", "smtp_address", fx.SENDER, "sender", "sender", True),
        O("m365_trace", "t2", "sender_address", "smtp_address", fx.SENDER, "sender", "sender", True),
        O("m365_ual", "u1", "user_id", "upn", fx.SENDER, "actor", "user", True)])
    assert len(res.clusters) == 2
    assert sorted(tuple(m.key_type for m in c.members) for c in res.clusters) == [("smtp_address",), ("upn",)]
    assert res.links == []   # the case-folded UPN heuristic reads UPNs only


T0 = datetime(2026, 10, 1)


def test_rounds_of_get_messagetracev2():
    R = caps.Round
    end = T0 + timedelta(days=8)
    assert caps.decide_rounds([R(T0, end, 400, 5000)], T0, end)["cap_state"] == "not_capped"
    # without a recorded -ResultSize, 400 rows may have been the size asked for
    r = caps.decide_rounds([R(T0, end, 400)], T0, end)
    assert r["cap_state"] == "not_evaluable" and "-ResultSize is not recorded" in r["cap_basis"][0]
    # a full round of the default size, continued by a round that returns fewer rows than its stated size: complete
    mid = T0 + timedelta(days=5)
    two = [R(T0, end, 1000, None, mid), R(T0, mid, 10, 1000)]
    assert caps.decide_rounds(two, T0, end)["cap_state"] == "not_capped"
    # the last round is full: rows are held back
    r = caps.decide_rounds([R(T0, end, 5000, None, mid)], T0, end)
    assert r["cap_state"] == "capped"
    assert caps.decide_rounds([R(T0, end, 250, 250, mid)], T0, end)["cap_state"] == "capped"
    # a round of more than 10 days is no round as the cmdlet returns one
    assert caps.decide_rounds([R(T0, T0 + timedelta(days=11), 5)], T0, T0 + timedelta(days=11)
                              )["cap_state"] == "not_evaluable"
    # rounds that do not reach the window's start
    assert caps.decide_rounds([R(T0 + timedelta(days=2), end, 5)], T0, end)["cap_state"] == "not_evaluable"
    assert caps.decide_rounds([], T0, end)["cap_state"] == "not_evaluable"


# ----- inspect ---------------------------------------------------------------------------------------------------

def test_inspect_reads_the_report_as_intake_does(tmp_path, capsys):
    p = tmp_path / "t.csv"
    p.write_bytes(fx.csv_bytes(fx.rows(3)))
    assert main(["m365", "inspect", str(p)]) == 0
    out = capsys.readouterr().out
    assert "family exo-message-trace, shape trace.eac_enhanced_csv" in out and fx.SENDER not in out
    assert main(["m365", "inspect", str(p), "--shape", "trace.v2_csv"]) == 3
    assert "no parser" in capsys.readouterr().err
    assert main(["m365", "inspect", str(p), "--source", "m365-ual"]) == 3
