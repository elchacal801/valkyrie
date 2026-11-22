"""M5 run 5 (design section 13): pseudonyms of 12 hex characters (Q67), the ``msg-`` class of message IDs in the
pseudonymized timeline export and pivot result (Q64), ``m365 restricted`` with ``--delete`` of the pack's restricted
folders (Q68), and the batched storage of record lists too large for one intake: staging files of at most
``pack.BATCH_ROWS`` rows inserted one per statement, and an ``auditLogQuery`` records list of one body per line read
one body at a time.

Fixtures: SCHEMA-DERIVED (tests/m365_ual_fixtures.py, tests/m365_trace_fixtures.py and tests/m365_entra_fixtures.py
say from which pages). The message ID form ``<GUID@ServerFQDN>`` with its angle brackets is the one the Exchange
Online message trace page gives (read on Microsoft Learn on 2026-11-22).
"""

import json
import os
import stat
import types

import duckdb
import pytest

from tests import m365_entra_fixtures as efx
from tests import m365_trace_fixtures as tfx
from tests import m365_ual_fixtures as ufx
from valkyrie_ir import pseudonyms
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import graph, identity_gate, pack, restricted, ual

COLLECTED = "2026-10-06T09:00:00Z"
MID = "<d9683b4c-127b-413a-ae2e-000000000001@contoso.example>"
DEVICE_NAMES = ("LAPTOP-SYNTH-JO", "=HYPERLINK(1)")


def _case(tmp_path, name="case"):
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    return root


def _file(root, name, data: bytes):
    p = root / "evidence" / name
    p.write_bytes(data)
    p.chmod(0o444)
    return p


def _ual(root, records, name="ual.csv"):
    rows = [ufx.sual_row(ad, k + 1, len(records)) for k, ad in enumerate(records)]
    p = _file(root, name, ufx.csv_bytes(ufx.SUAL_HEADER, rows))
    return main(["intake", str(root), str(p), "--source", "m365-ual", "--requested-start", "2026-09-25T00:00:00Z",
                 "--requested-end", COLLECTED, "--collected-utc", COLLECTED])


def _trace(root, rows):
    p = _file(root, "trace.csv", tfx.csv_bytes(rows))
    return main(["intake", str(root), str(p), "--source", "exo-message-trace", "--collected-utc", COLLECTED])


def _audit(root):
    return [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]


def _results(root, pattern):
    return sorted((root / "analysis" / "valkyrie" / "results").glob(pattern))


def _restricted(root):
    return sorted((root / "analysis" / "valkyrie" / "restricted").glob("*"))


# ----- Q67: 12 hex characters ---------------------------------------------------------------------------------------

def test_pseudonyms_take_12_hex_characters_and_the_8_character_form_is_no_pseudonym():
    key = b"\1" * 32
    for cls in pseudonyms.CLASSES:
        t = pseudonyms.token(key, cls, "value")
        assert t.startswith(f"{cls}-") and len(t) == len(cls) + 1 + 12
        assert pseudonyms.TOKEN.fullmatch(t)
    assert not pseudonyms.TOKEN.fullmatch("user-1a2b3c4d")
    assert not pseudonyms.TOKEN.fullmatch("user-1a2b3c4d5e6f7a8b")
    assert pseudonyms.TOKEN.fullmatch("msg-1a2b3c4d5e6f")


# ----- Q64: msg- pseudonyms -----------------------------------------------------------------------------------------

def test_a_message_id_is_pseudonymized_as_written_letter_case_and_brackets_kept():
    key = b"\1" * 32
    t = pseudonyms.token(key, "msg", MID)
    assert pseudonyms.token(key, "msg", f"  {MID}\t") == t                 # trimmed
    assert pseudonyms.token(key, "msg", MID.upper()) != t                  # case is part of the value
    assert pseudonyms.token(key, "msg", MID.strip("<>")) != t              # and so are the brackets
    assert pseudonyms.token(key, "msg", "arbitrary-value-without-at") .startswith("msg-")   # no @ is assumed
    assert pseudonyms.token(key, "msg", MID) != pseudonyms.token(key, "user", MID)


@pytest.fixture
def joined(tmp_path):
    """A UAL record and a message trace row of one message (one InternetMessageId), and one of another."""
    root = _case(tmp_path)
    recs = [ufx.audit_data(0, InternetMessageId=MID), ufx.audit_data(1, InternetMessageId=MID.upper())]
    assert _ual(root, recs) in (0, 1)
    assert _trace(root, [tfx.row(1, message_id=MID)]) in (0, 1)
    return root


def test_the_timeline_export_joins_the_ual_and_message_trace_on_one_msg_pseudonym(joined, capsys):
    capsys.readouterr()
    assert main(["m365", "timeline", str(joined), "--format", "jsonl"]) == 1
    (jl,) = _results(joined, "timeline-*.jsonl")
    lines = [json.loads(x) for x in jl.read_text().splitlines()]
    key = pseudonyms.load(Case.open(joined))
    tok = pseudonyms.token(key, "msg", MID)
    got = sorted((x["family"], x["internet_message_id"]) for x in lines if "internet_message_id" in x)
    assert got == sorted([("ual", tok), ("ual", pseudonyms.token(key, "msg", MID.upper())), ("trace", tok)])
    text = "".join(p.read_text() for p in _results(joined, "timeline-*"))
    assert "@" not in text and "d9683b4c" not in text
    (m,) = [json.loads(p.read_text()) for p in _results(joined, "timeline-*.json")]
    assert "internet_message_id" not in m["export"]["not_exported"]
    assert identity_gate.Gate(key, {}).found(text) == ["pseudonym"]   # the shareable gate refuses a msg- token


def test_pivot_on_a_msg_pseudonym_is_the_exact_match_never_the_heuristic_one(joined, capsys):
    capsys.readouterr()
    assert main(["m365", "pivot", str(joined), "--message-id", MID, "--json"]) == 1
    out = capsys.readouterr().out
    assert "Pivot on --message-id: 2 record(s) in the span, 1 more by a heuristic link (not merged)" in out
    key = pseudonyms.load(Case.open(joined))
    tok = pseudonyms.token(key, "msg", MID)
    (p,) = _results(joined, "pivot-*.json")
    doc = json.loads(p.read_text())
    assert doc["value"] == tok and sorted(doc["records"]) == ["trace", "ual"] and "@" not in p.read_text()
    assert all(r["record"]["internet_message_id"] == tok for fam in doc["records"].values() for r in fam)
    assert [r["record"]["internet_message_id"] for r in doc["heuristic"]["ual"]] == [
        pseudonyms.token(key, "msg", MID.upper())]
    capsys.readouterr()
    assert main(["m365", "pivot", str(joined), "--message-id", tok]) == 1   # the pseudonym joins as the value does
    assert "Pivot on --message-id: 2 record(s) in the span" in capsys.readouterr().out
    other = pseudonyms.token(key, "msg", MID.strip("<>"))
    assert main(["m365", "pivot", str(joined), "--message-id", other]) == 1   # no heuristic for a pseudonym
    out = capsys.readouterr().out
    assert "Pivot on --message-id: 0 record(s) in the span" in out and "heuristic link" not in out
    e = [x for x in _audit(joined) if x["command"] == "m365 pivot"][-1]
    assert tok in e["argv"] and "d9683b4c" not in json.dumps(e)


def test_pivot_takes_only_a_msg_pseudonym_for_a_message_id(joined, capsys):
    assert main(["m365", "pivot", str(joined), "--message-id", MID, "--json"]) == 1   # makes the key
    capsys.readouterr()
    assert main(["m365", "pivot", str(joined), "--message-id", "user-000000000000"]) == 3
    assert "a msg- pseudonym" in capsys.readouterr().err


# ----- m365 restricted ----------------------------------------------------------------------------------------------

@pytest.fixture
def rich(tmp_path):
    """UAL records with message IDs, a message trace row and sign-ins with a device ID and device name."""
    root = _case(tmp_path)
    recs = [ufx.audit_data(0, InternetMessageId=MID), ufx.audit_data(1)]
    assert _ual(root, recs) in (0, 1)
    assert _trace(root, [tfx.row(1, message_id=MID)]) in (0, 1)
    sis = [efx.signin_beta(n, deviceDetail={"deviceId": efx.guid(n, 9), "displayName": DEVICE_NAMES[n - 1],
                                            "operatingSystem": "Windows"}) for n in (1, 2)]
    p = _file(root, "signins.json", efx.body_bytes(efx.body(sis, version="beta")))
    assert main(["intake", str(root), str(p), "--source", "entra-signins", "--collected-utc", COLLECTED,
                 "--request", efx.request("beta")]) in (0, 1)
    return root


def _csv_rows(path):
    import csv
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def test_restricted_writes_the_pseudonym_map_owner_only_and_records_each_file(rich, capsys):
    capsys.readouterr()
    assert main(["m365", "restricted", str(rich), "--include-personal-data"]) == 0
    io = capsys.readouterr()
    assert "Restricted folder (owner-only): analysis/valkyrie/restricted/m365-" in io.out
    assert "in clear" in io.err
    (d,) = _restricted(rich)
    assert d.name.startswith("m365-") and stat.S_IMODE(os.lstat(d).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(d.parent).st_mode) == 0o700
    names = sorted(p.name for p in d.iterdir())
    assert names == ["README.txt", "devices.csv", "ip_addresses.csv", "pseudonyms.csv", "snapshot_objects.jsonl"]
    assert all(stat.S_IMODE(os.lstat(p).st_mode) == 0o600 for p in d.iterdir())
    key = pseudonyms.load(Case.open(rich))
    m = {(r["class"], r["value"]): r["pseudonym"] for r in _csv_rows(d / "pseudonyms.csv")}
    assert m[("msg", MID)] == pseudonyms.token(key, "msg", MID)
    assert m[("user", "jo@contoso.example")] == pseudonyms.token(key, "user", "jo@contoso.example")
    assert m[("ip", "192.0.2.10")] == pseudonyms.token(key, "ip", "192.0.2.10")
    assert m[("device", efx.guid(1, 9))] == pseudonyms.token(key, "device", efx.guid(1, 9))
    dev = _csv_rows(d / "devices.csv")
    assert {r["kind"] for r in dev} == {"device_id", "device_name"}
    assert sorted(r["value"] for r in dev if r["kind"] == "device_name") == ["'=HYPERLINK(1)", "LAPTOP-SYNTH-JO"]
    assert all(r["read_from"] for r in dev)   # a formula is neutralized above; each value says where it was read
    ips = _csv_rows(d / "ip_addresses.csv")
    assert {(r["family"], r["column"]) for r in ips} >= {("ual", "client_ip"), ("trace", "from_ip")}
    for p in d.iterdir():   # the key never leaves keys/
        assert key.hex() not in p.read_text(encoding="utf-8", errors="replace")
        assert key not in p.read_bytes()
    e = _audit(rich)[-1]
    assert e["command"] == "m365 restricted" and len(e["outputs"]) == 5
    assert all(o["path"].startswith("analysis/valkyrie/restricted/m365-") for o in e["outputs"])
    assert e["result"]["pseudonym_key"]["created"] is True and e["result"]["counts"]["pseudonyms"] >= 4
    assert main(["verify", str(rich)]) == 0


def test_restricted_without_microsoft_365_records_writes_nothing(tmp_path, capsys):
    root = _case(tmp_path)
    assert main(["m365", "restricted", str(root), "--include-personal-data"]) == 3
    assert "no store" in capsys.readouterr().err
    assert not (root / "analysis" / "valkyrie" / "restricted").exists()
    assert pseudonyms.load(Case.open(root)) is None


def test_restricted_needs_one_of_its_two_options(rich, capsys):
    with pytest.raises(SystemExit) as e:
        main(["m365", "restricted", str(rich)])
    assert e.value.code == 2


def test_delete_removes_an_m365_and_a_timeline_folder_and_verify_stops_expecting_them(rich, capsys):
    assert main(["m365", "restricted", str(rich), "--include-personal-data"]) == 0
    assert main(["m365", "timeline", str(rich), "--format", "jsonl", "--include-personal-data"]) == 1
    folders = _restricted(rich)
    assert sorted(f.name.split("-")[0] for f in folders) == ["m365", "timeline"]
    assert main(["verify", str(rich)]) == 0
    for f in folders:
        capsys.readouterr()
        assert main(["m365", "restricted", str(rich), "--delete", str(f)]) == 0
        assert "Deleted" in capsys.readouterr().out and not f.exists()
        e = _audit(rich)[-1]
        assert e["command"] == "m365 restricted (delete)" and e["result"]["directory"].endswith(f.name)
        assert all(x["sha256"] == x["recorded_sha256"] for x in e["result"]["deleted"])
    assert _restricted(rich) == []
    capsys.readouterr()
    assert main(["verify", str(rich)]) == 0, capsys.readouterr().out


def test_verify_reports_a_deleted_restricted_file_that_was_not_deleted_by_the_command(rich, capsys):
    assert main(["m365", "restricted", str(rich), "--include-personal-data"]) == 0
    (d,) = _restricted(rich)
    (d / "devices.csv").unlink()
    capsys.readouterr()
    assert main(["verify", str(rich)]) != 0
    assert "output missing since it was recorded" in capsys.readouterr().out


def test_delete_refuses_a_folder_it_did_not_make_and_one_with_entries_no_entry_recorded(rich, capsys, tmp_path):
    assert main(["m365", "restricted", str(rich), "--include-personal-data"]) == 0
    (d,) = _restricted(rich)
    other = d.parent / "recipients-20260101T000000Z"
    other.mkdir()
    for bad in (other, rich / "analysis" / "valkyrie" / "results", tmp_path / "elsewhere"):
        capsys.readouterr()
        assert main(["m365", "restricted", str(rich), "--delete", str(bad)]) == 3
        assert "Nothing was deleted" in capsys.readouterr().err
    fake = d.parent / "m365-20260101T000000Z"
    fake.mkdir()
    assert main(["m365", "restricted", str(rich), "--delete", str(fake)]) == 3
    assert "no audit entry recorded files" in capsys.readouterr().err
    (d / "notes.txt").write_text("analyst notes")
    assert main(["m365", "restricted", str(rich), "--delete", str(d)]) == 3
    assert "notes.txt" in capsys.readouterr().err and (d / "pseudonyms.csv").exists()
    (d / "notes.txt").unlink()
    link = d.parent / "m365-20260202T000000Z"
    link.symlink_to(d)
    assert main(["m365", "restricted", str(rich), "--delete", str(link)]) == 3
    assert d.exists() and (d / "pseudonyms.csv").exists()
    link.unlink()
    assert main(["m365", "restricted", str(rich), "--delete", str(d)]) == 0


def test_delete_checks_every_path_with_guard_output_before_removing(rich, capsys, monkeypatch):
    assert main(["m365", "restricted", str(rich), "--include-personal-data"]) == 0
    (d,) = _restricted(rich)
    seen = []
    real = Case.guard_output

    def spy(self, path):
        seen.append(os.path.basename(os.fspath(path)))
        return real(self, path)
    monkeypatch.setattr(Case, "guard_output", spy)
    assert main(["m365", "restricted", str(rich), "--delete", str(d)]) == 0
    assert set(seen) >= {"pseudonyms.csv", "devices.csv", "ip_addresses.csv", "snapshot_objects.jsonl", "README.txt",
                         d.name}


# ----- batched storage ----------------------------------------------------------------------------------------------

def _stored(root):
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        return (con.execute("SELECT ordinal, record_id, row_sha256, raw FROM m365_ual ORDER BY ordinal").fetchall(),
                con.execute("SELECT record_id, field, key_raw FROM m365_identity_obs ORDER BY 1, 2, 3").fetchall())
    finally:
        con.close()


def test_rows_are_staged_and_inserted_in_batches_with_the_same_rows_at_any_batch_size(tmp_path, monkeypatch):
    recs = [ufx.audit_data(k) for k in range(7)]
    one = _case(tmp_path, "one")
    assert _ual(one, recs) in (0, 1)
    calls = []
    real = pack._insert_staged

    def count(con, table, columns, stage):
        calls.append((table, len(stage.paths)))
        return real(con, table, columns, stage)
    monkeypatch.setattr(pack, "BATCH_ROWS", 2)
    monkeypatch.setattr(pack, "_insert_staged", count)
    many = _case(tmp_path, "many")
    assert _ual(many, recs) in (0, 1)
    assert ("m365_ual", 4) in calls   # 7 rows in staging files of 2
    assert _stored(one) == _stored(many)
    assert not any((many / "analysis" / "valkyrie" / "work").glob("*"))   # every staging file is removed


def test_a_failure_in_a_later_batch_leaves_no_row_of_the_file(tmp_path, monkeypatch, capsys):
    root = _case(tmp_path)
    assert _ual(root, [ufx.audit_data(0)], name="first.csv") in (0, 1)
    before = _stored(root)
    n = {"statements": 0}
    real = pack._insert_staged
    monkeypatch.setattr(pack, "BATCH_ROWS", 2)

    def failing(con, table, columns, stage):
        for k, path in enumerate(stage.paths):
            if table == "m365_ual" and k == 2:
                raise duckdb.IOException("synthetic failure of the third batch")
            real(con, table, columns, types.SimpleNamespace(paths=[path]))
            n["statements"] += table == "m365_ual"
    monkeypatch.setattr(pack, "_insert_staged", failing)
    recs = [ufx.audit_data(k) for k in range(10, 17)]
    capsys.readouterr()
    assert _ual(root, recs, name="second.csv") == 3
    assert n["statements"] == 2   # two batches went into the store before the third failed
    assert _stored(root) == before
    assert len(json.loads((root / "case.json").read_text())["evidence"]) == 1


def _lines(bodies) -> bytes:
    return b"".join(json.dumps(b).encode("utf-8") + b"\n" for b in bodies)


def test_a_records_list_of_one_body_per_line_is_read_one_body_at_a_time():
    bodies = [ufx.records_body([ufx.audit_log_record(3 * k + i) for i in range(3)]) for k in range(4)]
    data = _lines(bodies)
    lines = data.splitlines(keepends=True)
    read = {"n": 0}

    def chunks():
        for ln in lines:
            read["n"] += 1
            yield ln
    f = ual.GraphRecords(chunks(), encoding=None, stated_shape=None)
    it = iter(f)
    next(it)
    assert read["n"] <= 3 < len(lines)   # the first record is handed on before the file is read
    rest = list(it)
    assert len(rest) == 11 and read["n"] == len(lines)
    assert f.layout == "json_lines" and len(f.pages) == 4 and f.query_ids == [ufx.QUERY_ID]
    assert [len(p.values) for p in f.pages] == [3, 3, 3, 3]
    with pytest.raises(RuntimeError, match="handed on"):
        list(f.pages[0].values)   # only the count is kept: never an empty list


def test_a_streamed_records_list_is_still_refused_whole_for_a_late_defect(tmp_path, capsys):
    good = [ufx.records_body([ufx.audit_log_record(3 * k + i) for i in range(3)]) for k in range(3)]
    root = _case(tmp_path)
    data = _lines(good) + b'{"value": [ \n'
    p = _file(root, "records.json", data)
    capsys.readouterr()
    assert main(["intake", str(root), str(p), "--source", "m365-ual", "--collected-utc", COLLECTED]) == 3
    err = capsys.readouterr().err
    assert "line 4: the line does not parse as JSON" in err and "Nothing was changed" in err
    assert json.loads((root / "case.json").read_text())["evidence"] == []
    other = [ufx.records_body([ufx.audit_log_record(20)], query_id="00000000-0000-4000-8000-000000000001")]
    p2 = _file(root, "two-queries.json", _lines(good + other))
    assert main(["intake", str(root), str(p2), "--source", "m365-ual", "--collected-utc", COLLECTED]) == 3
    assert "2 different auditLogQuery ids" in capsys.readouterr().err
    assert json.loads((root / "case.json").read_text())["evidence"] == []


def test_drained_keeps_the_count_only():
    d = graph.Drained(5)
    assert len(d) == 5
    with pytest.raises(RuntimeError):
        iter(d).__next__()
    assert restricted.FOLDERS == {"m365-": "m365 restricted", "timeline-": "m365 timeline"}


# ----- Q70: the per-user cells are bounded --------------------------------------------------------------------------

def _licensed(tmp_path):
    from tests import m365_snapshot_fixtures as sfx
    root = _case(tmp_path)
    p = _file(root, "users.json", sfx.body("users", [sfx.user(n, [sfx.BUSINESS_STANDARD]) for n in (1, 2, 3)]))
    assert main(["intake", str(root), str(p), "--source", "m365-snapshot", "--collected-utc", COLLECTED,
                 "--request", sfx.request("users?$select=id,userPrincipalName,assignedLicenses")]) in (0, 1)
    assert _ual(root, [ufx.audit_data(k) for k in range(3)]) in (0, 1)
    return root


def test_the_per_user_cells_are_left_out_with_their_count_above_the_limit(tmp_path, capsys, monkeypatch):
    from valkyrie_ir.m365 import coverage_rules
    root = _licensed(tmp_path)
    capsys.readouterr()
    assert main(["m365", "coverage", str(root), "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    owners = [c for c in doc["cells"] if c["principal_set"]["kind"] == "owner"]
    days = len({c["day"] for c in owners})
    assert len(owners) == 3 * days and doc["facts"]["principals_limit"] is None
    monkeypatch.setattr(coverage_rules, "OWNER_CELL_LIMIT", 3 * days - 1)
    assert main(["m365", "coverage", str(root), "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert not [c for c in doc["cells"] if c["principal_set"]["kind"] == "owner"]
    assert doc["facts"]["principals_limit"] == {"users": 3, "paths": 1, "days": days, "cells": 3 * days,
                                                "limit": 3 * days - 1}
    assert f"would number {3 * days:,}" in doc["facts"]["principals_not_built"] and doc["facts"]["principals"] == []
    assert main(["m365", "coverage", str(root), "--by", "user"]) == 1
    assert "more than the" in capsys.readouterr().out


def test_left_out_per_user_cells_keep_the_status_from_covered():
    from types import SimpleNamespace
    from valkyrie_ir.m365 import coverage_output
    cov = SimpleNamespace(status=lambda: "covered")
    facts = {"entries": [], "conflicts": []}
    assert coverage_output.status(cov, facts) == "covered"
    assert coverage_output.status(cov, dict(facts, principals_limit={"cells": 9, "limit": 8})) == \
        "covered_with_limits"


# ----- review of M5 run 5 -------------------------------------------------------------------------------------------

def test_no_device_name_or_identity_in_any_report_or_result_file_of_the_m5_commands(rich, capsys):
    """The device-name part of the M5 exit criterion over a case whose sign-ins name devices (the generator's do not)."""
    capsys.readouterr()
    assert main(["m365", "coverage", str(rich), "--json"]) == 1
    assert main(["m365", "report", str(rich), "--shareable"]) == 1
    assert main(["m365", "timeline", str(rich), "--format", "jsonl"]) == 1
    assert main(["m365", "pivot", str(rich), "--identity", "jo@contoso.example", "--json"]) == 1
    assert main(["m365", "pivot", str(rich), "--device", efx.guid(1, 9), "--json"]) == 1
    capsys.readouterr()   # the terminal rows of the pivot hold values in clear (design section 8)
    assert main(["m365", "restricted", str(rich), "--include-personal-data"]) == 0
    printed = capsys.readouterr()
    files = sorted(p for p in (rich / "reports").glob("*") if p.is_file()) + _results(rich, "*")
    assert {f.name.split("-")[0] for f in _results(rich, "*")} == {"coverage", "timeline", "pivot"}
    key = pseudonyms.load(Case.open(rich))
    texts = [f.read_text(encoding="utf-8") for f in files]
    for t in texts:
        low = t.lower()
        assert "laptop-synth-jo" not in low and "hyperlink" not in low and efx.guid(1, 9) not in low
        assert not identity_gate.ADDRESS.search(t) and "jo example" not in low
    assert any(pseudonyms.token(key, "device", DEVICE_NAMES[0]) in t for t in texts)   # masked, not dropped
    assert any(pseudonyms.token(key, "device", efx.guid(1, 9)) in t for t in texts)
    assert "LAPTOP" not in printed.out + printed.err   # what m365 restricted prints holds no value


def test_delete_exits_1_when_a_file_changed_since_it_was_recorded(rich, capsys):
    assert main(["m365", "restricted", str(rich), "--include-personal-data"]) == 0
    (d,) = _restricted(rich)
    f = d / "devices.csv"
    f.chmod(0o600)
    f.write_text("changed\n")
    capsys.readouterr()
    assert main(["m365", "restricted", str(rich), "--delete", str(d)]) == 1
    assert "changed since they were recorded" in capsys.readouterr().err and not d.exists()
    (x,) = [x for x in _audit(rich)[-1]["result"]["deleted"] if x["path"].endswith("devices.csv")]
    assert x["sha256"] != x["recorded_sha256"]
    assert main(["verify", str(rich)]) == 0


def test_a_pseudonym_collision_refuses_the_restricted_folder(rich, capsys, monkeypatch):
    monkeypatch.setattr(pseudonyms, "token", lambda key, cls, value: f"{cls}-000000000000")
    log = (rich / "logs" / "valkyrie-audit.jsonl").read_bytes()
    capsys.readouterr()
    assert main(["m365", "restricted", str(rich), "--include-personal-data"]) == 3
    err = capsys.readouterr().err
    assert "collision" in err and "nothing was written" in err and "@" not in err
    assert _restricted(rich) == [] and (rich / "logs" / "valkyrie-audit.jsonl").read_bytes() == log


def test_a_store_without_microsoft_365_tables_is_refused(tmp_path, capsys):
    root = _case(tmp_path)
    p = _file(root, "ipintel.csv", b"network,asn,as_org,country\n192.0.2.0/24,64500,Example AS,US\n")
    assert main(["intake", str(root), str(p), "--source", "ip-intel"]) in (0, 1)
    assert Case.open(root).db_path.exists()
    capsys.readouterr()
    assert main(["m365", "restricted", str(root), "--include-personal-data"]) == 3
    assert "no Microsoft 365 records" in capsys.readouterr().err
    assert pseudonyms.load(Case.open(root)) is None and _restricted(root) == []


def test_verify_reports_a_key_replaced_after_m365_restricted_made_it(rich, capsys):
    assert main(["m365", "restricted", str(rich), "--include-personal-data"]) == 0
    assert _audit(rich)[-1]["result"]["pseudonym_key"]["created"] is True
    kp = pseudonyms.key_path(Case.open(rich))
    kp.chmod(0o600)
    kp.write_bytes(b"\7" * 32)
    capsys.readouterr()
    assert main(["verify", str(rich)]) != 0
    assert "its key_id differs" in capsys.readouterr().out


def test_the_shareable_markdown_says_its_counts_include_the_per_user_cells(tmp_path, capsys):
    root = _licensed(tmp_path)
    capsys.readouterr()
    assert main(["m365", "report", str(root), "--shareable"]) == 1
    (sj,) = (root / "reports").glob("m365-shareable-*.json")
    (md,) = (root / "reports").glob("m365-shareable-*.md")
    pu = json.loads(sj.read_text())["per_user"]
    assert pu["principal_sets"] == 3 and pu["cells"] == sum(pu["user_days_by_code"].values()) > 0
    assert (f"These counts include the {pu['cells']:,} cell(s) of the per-user principal sets, whose scopes this "
            f"report replaces by counts") in md.read_text()
    (full,) = [p for p in (root / "reports").glob("m365-2*.md")]
    assert "These counts include" not in full.read_text()   # the full report lists the sets themselves
