"""Regression tests for valkyrie-ir intake and case integrity (adversarial re-check, 2026-10-09).

Every input here is SYNTHETIC, built inline in the documented SendGrid column order or as a minimal Stats API body.
None is a capture of real SendGrid output.
"""

import gzip
import json
import os
import shutil
import signal
import struct
import zipfile

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir import cli  # noqa: E402
from valkyrie_ir.case import Case  # noqa: E402
from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import ingest  # noqa: E402
from valkyrie_ir.sendgrid import schema  # noqa: E402

from tests.test_valkyrie_ir_sendgrid import HEADER, OK, T0, intake, new_case, report, row, store, write_csv  # noqa: E402

W = {"requested_start": "2025-10-07T00:00:00Z", "requested_end": "2025-10-08T00:00:00Z", "filter": "k"}
SMALL = "processed,message_id,event,email,originating_ip,subject\n"


def small(i, subject="Invoice", ts=None):
    """One SYNTHETIC record with a 6-column header (SMALL)."""
    return f"{ts or T0 + i},m{i}.x,processed,u{i}@d.example,198.51.100.7,{subject}\n"


def put(root, name, data: bytes):
    p = root / "evidence" / name
    p.write_bytes(data)
    os.chmod(p, 0o444)
    return p


def entry(root, i=0):
    return Case.open(root).evidence[i]


def audit_entries(root):
    return [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines() if x.strip()]


# ----- 1. timestamp plausibility -----------------------------------------------------------------------------------

def test_implausible_timestamps_are_kept_raw_but_never_used_and_never_crash(tmp_path, capsys):
    root = new_case(tmp_path)
    values = ["2025-10-07 00:00:00", "0000-01-01 00:00:00", "0001-01-01T00:00:00Z", "1970-01-01T00:00:00Z",
              "26121007140000", "99999-01-01 00:00:00", "4102444800", "9999999999"]
    f = write_csv(root / "evidence" / "ts.csv", [row(v, i) for i, v in enumerate(values)])
    assert intake(root, f, **W) == 1
    err = capsys.readouterr().err
    assert "Traceback" not in err and "7 timestamp(s) parse to a time before 2009-01-01" in err
    e = entry(root)
    assert e["ts_implausible"] == 7 and e["ts_unparsed"] == 0
    assert e["ts_min_utc"] == e["ts_max_utc"] == "2025-10-07T00:00:00.000000Z"
    assert e["ts_plausible_range"]["from_utc"] == "2009-01-01T00:00:00Z"
    with store(root) as con:
        got = con.execute("SELECT ts_raw, ts_utc IS NULL, ts_precision, ts_assumed_tz FROM sg_event "
                          "ORDER BY ordinal").fetchall()
    assert [g[0] for g in got] == values                       # kept verbatim
    assert [g[1] for g in got] == [False] + [True] * 7          # but never used as a time
    assert all(g[2] is None and g[3] is False for g in got[1:])


# ----- 2. click URLs ------------------------------------------------------------------------------------------------

def test_click_url_with_an_invalid_percent_escape_does_not_abort_intake(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0, 1, event="click", url="https://login%FFsecure.example/p"),
            row(T0 + 1, 2, event="click", url="https://ok%2Eexample/"),
            row(T0 + 2, 3, event="click", url="not a url")]
    f = write_csv(root / "evidence" / "u.csv", rows)
    assert intake(root, f, **W) in OK
    with store(root) as con:
        domains = [r[0] for r in con.execute("SELECT url_domain FROM sg_event ORDER BY ordinal").fetchall()]
    assert domains == ["login%ffsecure.example", "ok.example", None]


# ----- 3. zip containers --------------------------------------------------------------------------------------------

def test_non_activity_members_do_not_abort_a_support_zip(tmp_path, capsys):
    root = new_case(tmp_path)
    act = SMALL + "".join(small(i) for i in range(10))
    zp = root / "evidence" / "bulk.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("activity_part1.csv.gz", gzip.compress(act.encode()))
        z.writestr("README.txt", "Exported by support, ticket 12345, window 2025-10-07 UTC\n")
        z.writestr("bounces.csv", "created,email,reason,status\n1759795200,u1@d.example,550 user unknown,5.1.1\n")
    assert intake(root, zp, **W) == 1
    assert "was not parsed" in capsys.readouterr().err
    ev = Case.open(root).evidence
    assert [e["role"] for e in ev] == ["container", "parsed", "member-not-parsed", "member-not-parsed"]
    assert ev[1]["records_parsed"] == 10 and "no timestamp column" in ev[3]["reason"]
    assert main(["verify", str(root)]) == 0


def test_member_sniffing_honours_delimiter_and_encoding(tmp_path):
    root = new_case(tmp_path)
    semi = SMALL.replace(",", ";") + "".join(small(i).replace(",", ";") for i in range(5))
    z1 = root / "evidence" / "semi.zip"
    with zipfile.ZipFile(z1, "w") as z:
        z.writestr("activity.csv", semi)
    assert intake(root, z1, delimiter=";", **W) in OK
    z2 = root / "evidence" / "u16.zip"
    with zipfile.ZipFile(z2, "w") as z:
        z.writestr("activity.txt", (SMALL + "".join(small(i + 20) for i in range(5))).encode("utf-16"))
    assert intake(root, z2, encoding="utf-16", **W) in OK
    ev = Case.open(root).evidence
    assert [(e["role"], e.get("records_parsed")) for e in ev] == [
        ("container", None), ("parsed", 5), ("container", None), ("parsed", 5)]


def test_a_stats_member_left_unparsed_can_be_parsed_by_a_second_intake(tmp_path, capsys):
    root = new_case(tmp_path)
    zp = root / "evidence" / "collection.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("activity.csv", SMALL + "".join(small(i) for i in range(5)))
        z.writestr("stats.json", json.dumps([{"date": "2025-10-07", "stats": [{"metrics": {"processed": 9}}]}]))
    assert intake(root, zp, **W) == 1
    assert [e["role"] for e in Case.open(root).evidence] == ["container", "parsed", "member-not-parsed"]
    assert intake(root, zp, source="sendgrid-stats-json") in OK
    ev = Case.open(root).evidence
    assert [e["role"] for e in ev] == ["container", "parsed", "parsed"]
    assert ev[2]["source_type"] == "sendgrid-stats-json" and ev[2]["stats_rows"] == 1
    assert ev[2]["retries"][0]["previous_source_type"] == "sendgrid-activity-csv"
    capsys.readouterr()
    assert intake(root, zp, source="sendgrid-stats-json") == 0        # nothing left: skipped with a note
    assert "skipped" in capsys.readouterr().err
    assert main(["verify", str(root)]) == 0
    assert report(root)["reconciliation"]["rows"][0]["stats_processed"] == 9


def _patch_zip(path, local_off, central_off, value, fmt="<H"):
    """Overwrite one field of every local and central header of a SYNTHETIC zip (to fake encryption etc.)."""
    data = bytearray(path.read_bytes())
    for sig, off in ((b"PK\x03\x04", local_off), (b"PK\x01\x02", central_off)):
        i = data.find(sig)
        while i != -1:
            struct.pack_into(fmt, data, i + off, value)
            i = data.find(sig, i + 4)
    path.write_bytes(bytes(data))


@pytest.mark.parametrize("kind", ["encrypted", "deflate64"])
def test_encrypted_or_deflate64_zip_is_refused_cleanly(tmp_path, capsys, kind):
    root = new_case(tmp_path)
    zp = root / "evidence" / "x.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.csv", SMALL + small(1))
    if kind == "encrypted":
        _patch_zip(zp, 6, 8, 0x1)
    else:
        _patch_zip(zp, 8, 10, 9)
    assert intake(root, zp, **W) == 3
    err = capsys.readouterr().err
    assert "Traceback" not in err and ("encrypted" in err if kind == "encrypted" else "Deflate64" in err)
    assert "Nothing was changed" in err and Case.open(root).evidence == []
    assert not any((root / "analysis" / "valkyrie" / "extracted").glob("*"))


def test_leftover_partial_extractions_are_flagged_and_removed(tmp_path, capsys):
    root = new_case(tmp_path)
    left = root / "analysis" / "valkyrie" / "extracted" / ".tmp-0123456789abcdef-4242"
    left.mkdir(parents=True)
    (left / "000_a.csv").write_text("partial copy")
    assert main(["verify", str(root)]) == 1
    assert "leftover extraction" in capsys.readouterr().out
    f = write_csv(root / "evidence" / "a.csv", [row(T0, 1)])
    assert intake(root, f, **W) in OK
    assert not left.exists()
    assert audit_entries(root)[-1]["result"]["removed_leftover_extractions"] == [
        "analysis/valkyrie/extracted/.tmp-0123456789abcdef-4242"]
    assert main(["verify", str(root)]) == 0


# ----- 4. line accounting -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name,data", [
    ("two_blank_end", (SMALL + small(0) + small(1) + "\n\n").encode()),
    ("three_blank_mid", (SMALL + small(0) + "\n\n\n" + small(1)).encode()),
    ("crlf_two_blank_end", (SMALL + small(0) + small(1) + "\n\n").replace("\n", "\r\n").encode()),
    ("cr_blank", (SMALL + small(0) + "\n" + small(1)).replace("\n", "\r").encode()),
    ("multiline_reject", (SMALL + small(0) + small(1, subject='"line one\nline two",EXTRA')).encode()),
    ("quoted_blank_line", (SMALL + small(0, subject='"a\n\nb"') + small(1)).encode()),
])
def test_well_formed_files_are_accounted_exactly(tmp_path, name, data):
    root = new_case(tmp_path)
    f = put(root, f"{name}.csv", data)
    assert intake(root, f, **W) in OK
    e = entry(root)
    assert e["lines_unaccounted"] == 0 and e["line_accounting"]["residual"] == 0
    assert e["records_parsed"] + e["records_rejected"] == 2


def test_rejected_records_are_numbered_by_physical_line(tmp_path):
    root = new_case(tmp_path)
    data = (SMALL + small(0, subject='"one\ntwo\nthree"') + "\n" + small(1) + small(2, subject="x,EXTRA")
            + small(3)).encode()
    f = put(root, "r.csv", data)
    assert intake(root, f, **W) == 1
    # header 1, record 0 on lines 2-4, blank line 5, record 1 on line 6, the bad record on line 7
    with store(root) as con:
        assert con.execute("SELECT DISTINCT line FROM sg_reject").fetchall() == [(7,)]
    assert entry(root)["reject_line_numbers"].startswith("physical lines")


def test_blank_lines_inside_quotes_do_not_mask_swallowed_records(tmp_path, capsys):
    root = new_case(tmp_path)
    data = (SMALL + small(0, subject='"x\n\ny"') + small(1) + small(2, subject='"unclosed')
            + small(3, subject="swallowed")).encode()
    f = put(root, "m.csv", data)
    assert intake(root, f, **W) == 3
    err = capsys.readouterr().err
    assert "look like the start of a separate record" in err and "line 7" in err
    assert Case.open(root).evidence == []


def test_a_swallowed_run_that_closes_cleanly_is_flagged(tmp_path, capsys):
    root = new_case(tmp_path)
    rows = [small(i) for i in range(20)]
    rows[10] = small(10, subject='"Hello friend')
    rows[14] = small(14, subject='Size 27"')
    f = put(root, "merge.csv", (SMALL + "".join(rows)).encode())
    assert intake(root, f, **W) == 3
    assert "parsed record #11" in capsys.readouterr().err
    assert intake(root, f, accept_unaccounted_lines=True, **W) == 1
    e = entry(root)
    assert e["records_parsed"] == 16 and e["lines_unaccounted"] == 4 and e["records_upper_bound"] == 20
    assert e["line_accounting"]["suspected_swallowed_lines"] == [13, 14, 15, 16]


def test_accepted_unaccounted_lines_keep_the_cap_open(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(schema, "ACTIVITY_CSV_CAP", 20)
    root = new_case(tmp_path)
    rows = [small(i) for i in range(20)]
    rows[14] = small(14, subject='"never closed')
    f = put(root, "capped.csv", (SMALL + "".join(rows)).encode())
    assert intake(root, f, accept_unaccounted_lines=True, **W) == 1
    e = entry(root)
    assert (e["records_parsed"], e["records_rejected"], e["lines_unaccounted"]) == (14, 1, 5)
    assert e["records_upper_bound"] == 20
    assert "may have reached the 20-event export cap" in capsys.readouterr().err


def test_utf16_little_endian_is_accounted_and_big_endian_is_refused(tmp_path, capsys):
    root = new_case(tmp_path)
    text = SMALL + small(0) + small(1, subject="CafĊ promo 上海") + small(2)
    le = put(root, "le.csv", text.encode("utf-16"))
    assert intake(root, le, encoding="utf-16", **W) in OK
    e = entry(root)
    assert e["records_parsed"] == 3 and e["lines_unaccounted"] == 0
    be = put(root, "be.csv", b"\xfe\xff" + text.encode("utf-16-be"))
    assert intake(root, be, encoding="utf-16", **W) == 3
    assert "big-endian" in capsys.readouterr().err


# ----- 5. timestamp formats and encodings ---------------------------------------------------------------------------

def test_ts_format_with_am_pm_or_offset_is_tried_first(tmp_path):
    cases = [("%m/%d/%Y %I:%M:%S %p", "10/7/2025 2:00:00 PM", "UTC", ("14:00:00", True, "s")),
             ("%m/%d/%Y %I:%M %p", "10/7/2025 2:00 PM", "America/New_York", ("18:00:00", True, "minute")),
             ("%d/%m/%Y %H:%M:%S %z", "07/10/2025 14:00:00 +0200", "UTC", ("12:00:00", False, "s"))]
    for i, (fmt, value, tz, want) in enumerate(cases):
        root = new_case(tmp_path, f"c{i}")
        f = write_csv(root / "evidence" / "t.csv", [row(value, 1)])
        assert intake(root, f, ts_format=fmt, assume_tz=tz, **W) in OK
        with store(root) as con:
            got = con.execute("SELECT strftime(ts_utc, '%H:%M:%S'), ts_assumed_tz, ts_precision "
                              "FROM sg_event").fetchone()
        assert got == want, (fmt, got)


def test_excel_cp1252_files_get_a_clear_message_and_can_be_read(tmp_path, capsys):
    root = new_case(tmp_path)
    subject = "Facture réglée – €5"
    text = ",".join(HEADER) + "\n" + ",".join(row(T0, 1, subject=subject)) + "\n"
    f = put(root, "excel.csv", text.encode("cp1252"))
    assert intake(root, f, **W) == 3
    err = capsys.readouterr().err
    assert "not valid UTF-8" in err and "--encoding cp1252" in err and Case.open(root).evidence == []
    assert intake(root, f, encoding="cp1252", **W) in OK
    with store(root) as con:
        assert con.execute("SELECT subject FROM sg_event").fetchone()[0] == subject
    hdr = put(root, "hdr.csv", ("processed,message_id,event,état\n").encode("cp1252") + b"1759795200,m1,x,y\n")
    assert intake(root, hdr, **W) == 3
    assert "--encoding cp1252" in capsys.readouterr().err


# ----- 6. failure and interruption recovery -------------------------------------------------------------------------

def test_failed_multi_file_intake_keeps_earlier_files_recorded_and_can_be_rerun(tmp_path, capsys):
    root = new_case(tmp_path)
    a = put(root, "a.csv", (SMALL + small(0) + small(1)).encode())
    b = put(root, "b.csv", (SMALL + small(2, subject='"unclosed') + small(3)).encode())
    assert intake(root, a, b, **W) == 3
    assert "stays in the case and is recorded" in capsys.readouterr().err
    assert [e["path"] for e in Case.open(root).evidence] == ["evidence/a.csv"]
    assert main(["verify", str(root)]) == 0
    assert intake(root, a, b, accept_unaccounted_lines=True, **W) == 1
    assert [e["path"] for e in Case.open(root).evidence] == ["evidence/a.csv", "evidence/b.csv"]
    assert "evidence/a.csv skipped" in capsys.readouterr().err
    assert main(["verify", str(root)]) == 0


def test_sigterm_during_intake_is_recorded_and_leaves_a_consistent_case(tmp_path, monkeypatch, capsys):
    root = new_case(tmp_path)
    a = put(root, "a.csv", (SMALL + small(0)).encode())
    b = put(root, "b.csv", (SMALL + small(1)).encode())
    real = ingest._parse_one

    def dies_on_b(con, path, *rest):
        if path.name == "b.csv":
            os.kill(os.getpid(), signal.SIGTERM)
            for _ in range(1000):
                pass
        return real(con, path, *rest)

    monkeypatch.setattr(ingest, "_parse_one", dies_on_b)
    assert intake(root, a, b, **W) == 128 + signal.SIGTERM
    assert [e["path"] for e in Case.open(root).evidence] == ["evidence/a.csv"]
    assert audit_entries(root)[-1]["command"] == "intake (failed)"
    assert main(["verify", str(root)]) == 0
    monkeypatch.setattr(ingest, "_parse_one", real)
    assert intake(root, a, b, **W) in OK
    assert main(["verify", str(root)]) == 0


class _Killed(BaseException):
    """Stands in for kill -9 / power loss: nothing after it runs."""


def test_a_kill_between_manifest_save_and_audit_is_repaired_explicitly(tmp_path, monkeypatch, capsys):
    root = new_case(tmp_path)
    a = put(root, "a.csv", (SMALL + small(0) + small(1)).encode())
    real = cli._audit

    def killed(case, command, *rest, **kw):
        if command.startswith("intake"):
            raise _Killed()
        return real(case, command, *rest, **kw)

    monkeypatch.setattr(cli, "_audit", killed)
    with pytest.raises(_Killed):
        intake(root, a, **W)
    monkeypatch.setattr(cli, "_audit", real)
    assert len(Case.open(root).evidence) == 1            # case.json was saved, the audit entry was not
    capsys.readouterr()
    assert intake(root, a, **W) == 3
    assert "case repair" in capsys.readouterr().err
    assert main(["case", "repair", str(root), "--dry-run"]) == 1
    assert len(Case.open(root).evidence) == 1            # a dry run changes nothing
    assert main(["case", "repair", str(root)]) == 1
    out = capsys.readouterr().out
    assert "its intake was never recorded" in out and "sg_event row(s) for evidence 1" in out
    assert Case.open(root).evidence == []
    assert audit_entries(root)[-1]["command"] == "case repair"
    assert main(["verify", str(root)]) == 0
    assert intake(root, a, **W) in OK
    assert main(["verify", str(root)]) == 0
    assert main(["case", "repair", str(root)]) == 0      # nothing left to repair


def test_hand_edits_are_not_accepted_by_repair(tmp_path, capsys):
    root = new_case(tmp_path)
    a = put(root, "a.csv", (SMALL + small(0)).encode())
    assert intake(root, a, **W) in OK
    m = root / "case.json"
    m.write_text(m.read_text().replace('"filter": "k"', '"filter": "edited"'))
    capsys.readouterr()
    assert main(["case", "repair", str(root)]) == 3
    assert "cannot explain" in capsys.readouterr().err
    assert '"edited"' in m.read_text()


def test_orphan_store_rows_are_flagged_and_removed_by_the_next_intake(tmp_path, capsys):
    root = new_case(tmp_path)
    assert intake(root, put(root, "a.csv", (SMALL + small(0)).encode()), **W) in OK
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"))
    con.execute("INSERT INTO sg_event SELECT 7, ordinal, record_id, row_sha256, ts_raw, ts_utc, ts_precision, "
                "ts_assumed_tz, event, message_id, msg_root, recv_message_id, api_key_id, credential_id, email, "
                "email_domain, from_addr, subject, originating_ip, outbound_ip, outbound_ip_type, reason, url, "
                "url_domain, mx, attempt, asm_group_id, template_id, category, subuser, user_agent, raw FROM sg_event")
    con.execute("INSERT INTO sg_stats VALUES (8, DATE '2025-10-07', 'global', '', 'processed', 5)")
    con.close()
    assert main(["verify", str(root)]) == 1
    assert "'valkyrie-ir case repair' removes them" in capsys.readouterr().out
    assert intake(root, put(root, "b.csv", (SMALL + small(1)).encode()), **W) in OK
    assert audit_entries(root)[-1]["result"]["removed_orphan_store_rows"] == {
        "sg_event": {"7": 1}, "sg_stats": {"8": 1}}
    assert main(["verify", str(root)]) == 0


# ----- 7. copied cases ----------------------------------------------------------------------------------------------

def test_a_copied_case_checks_its_own_files_and_refuses_hand_edits(tmp_path, capsys):
    root = new_case(tmp_path, "orig")
    f = write_csv(root / "evidence" / "a.csv", [row(T0 + i, i) for i in range(3)])
    assert intake(root, f, **W) in OK
    report(root)
    copy = tmp_path / "copy"
    shutil.copytree(root, copy)
    assert main(["verify", str(copy)]) == 0
    capsys.readouterr()
    with open(copy / "evidence" / "a.csv", "a") as fh:
        fh.write(",".join(row(T0 + 9, 9)) + "\n")
    assert main(["verify", str(copy)]) == 1
    out = capsys.readouterr().out
    assert "SHA-256 is now" in out and str(copy / "evidence" / "a.csv") in out
    assert main(["verify", str(root)]) == 0
    m = copy / "case.json"
    m.write_text(m.read_text().replace('"filter": "k"', '"filter": "edited"'))
    capsys.readouterr()
    assert intake(copy, write_csv(copy / "evidence" / "b.csv", [row(T0, 5)]), **W) == 3
    assert "changed outside valkyrie-ir" in capsys.readouterr().err


def test_paths_recorded_absolute_by_older_versions_and_relative_now_count_as_one_file(tmp_path):
    from valkyrie_ir import audit
    root = new_case(tmp_path)
    log = root / "logs" / "valkyrie-audit.jsonl"
    audit.append(log, "x", [], outputs=[{"path": str(root / "reports" / "r.md"), "sha256": "a" * 64}])
    audit.append(log, "y", [], outputs=[{"path": "reports/r.md", "sha256": "b" * 64}])
    got = audit.recorded_outputs(log, cli._key(Case.open(root)))
    assert got["reports/r.md"] == "b" * 64 and str(root / "reports" / "r.md") not in got


# ----- 8. annotate on a container -----------------------------------------------------------------------------------

def test_annotate_on_a_zip_container_applies_to_its_members(tmp_path):
    root = new_case(tmp_path)
    zp = root / "evidence" / "bulk.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("p1.csv", SMALL + small(0))
        z.writestr("p2.csv", SMALL + small(1))
    assert intake(root, zp) == 1
    assert main(["evidence", "annotate", str(root), "1", "--requested-start", "2025-10-07T00:00:00Z",
                 "--requested-end", "2025-10-07T01:00:00Z", "--filter", "key dev"]) == 0
    ev = Case.open(root).evidence
    assert all(e["requested_end"] == "2025-10-07T01:00:00Z" and e["filter"] == "key dev" for e in ev)
    assert ev[1]["annotations"][0]["via_container"] == 1
    assert audit_entries(root)[-1]["result"]["changes"].keys() == {"1", "2", "3"}
    assert report(root)["coverage"][0]["edges"]["requested_end_utc"] == "2025-10-07T01:00:00Z"


# ----- 9 and 10. Stats API files ------------------------------------------------------------------------------------

def test_repeated_values_inside_one_stats_file_are_never_added(tmp_path, capsys):
    root = new_case(tmp_path)
    assert intake(root, write_csv(root / "evidence" / "a.csv", [row(T0, 1)]), **W) in OK
    st = put(root, "joined.json", json.dumps([
        {"date": "2025-10-07", "stats": [{"metrics": {"processed": 600000}}]},
        {"date": "2025-10-07", "stats": [{"metrics": {"processed": 14000000}}]}]).encode())
    assert intake(root, st, source="sendgrid-stats-json") == 1
    assert "were not added together" in capsys.readouterr().err
    e = entry(root, 1)
    assert e["stats_rows"] == 1 and e["stats_values_read"] == 2 and e["stats_repeated_values"] == 1
    assert e["stats_repeats"] == [{"day": "2025-10-07", "scope": "global", "metric": "processed",
                                   "values": [600000, 14000000], "stored": 14000000}]
    assert report(root)["reconciliation"]["rows"][0]["stats_processed"] == 14000000


def test_weekly_buckets_are_detected_and_a_single_bucket_gets_a_note(tmp_path, capsys):
    root = new_case(tmp_path)
    weekly = put(root, "weekly.json", json.dumps([
        {"date": "2025-09-29", "stats": [{"metrics": {"processed": 7}}]},
        {"date": "2025-10-06", "stats": [{"metrics": {"processed": 9}}]}]).encode())
    assert intake(root, weekly, source="sendgrid-stats-json") == 1
    assert "taken as weekly buckets" in capsys.readouterr().err
    assert entry(root)["aggregated_by"] == "week" and entry(root)["aggregated_by_basis"].startswith("detected")
    one = put(root, "one.json", json.dumps([{"date": "2025-10-06", "stats": [{"metrics": {"processed": 9}}]}])
              .encode())
    assert intake(root, one, source="sendgrid-stats-json") == 0
    assert "cannot be told from it" in capsys.readouterr().err
    assert main(["evidence", "annotate", str(root), "2", "--aggregated-by", "week"]) == 0
    assert entry(root, 1)["aggregated_by"] == "week"
    assert main(["evidence", "annotate", str(root), "2", "--aggregated-by", "month", "--note", "x"]) == 0
    assert intake(root, write_csv(root / "evidence" / "a.csv", [row(T0, 1)]), **W) in OK
    assert main(["evidence", "annotate", str(root), "3", "--aggregated-by", "week"]) == 3


def test_stats_values_out_of_range_and_deep_json_give_clear_errors(tmp_path, capsys):
    root = new_case(tmp_path)
    big = put(root, "big.json", json.dumps([{"date": "2025-10-07", "stats": [{"metrics": {"processed": 2 ** 63}}]}])
              .encode())
    assert intake(root, big, source="sendgrid-stats-json") == 3
    deep = put(root, "deep.json", b"[" * 100000 + b"]" * 100000)
    assert intake(root, deep, source="sendgrid-stats-json") == 3
    err = capsys.readouterr().err
    assert "out of range" in err and "nested too deeply" in err and "Traceback" not in err
    with store(root) as con:
        assert con.execute("SELECT count(*) FROM sg_stats").fetchone()[0] == 0


# ----- 11. unexpected errors ----------------------------------------------------------------------------------------

def test_unexpected_errors_exit_4_with_one_line_and_debug_traceback(tmp_path, monkeypatch, capsys):
    root = new_case(tmp_path)

    def boom(case, problems):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "_verify_store", boom)
    capsys.readouterr()
    assert main(["verify", str(root)]) == cli.EXIT_UNEXPECTED == 4
    err = capsys.readouterr().err
    assert "unexpected RuntimeError: boom" in err and "Traceback" not in err and "valkyrie-ir verify" in err
    monkeypatch.setenv("VALKYRIE_DEBUG", "1")
    assert main(["verify", str(root)]) == 4
    assert "Traceback" in capsys.readouterr().err
