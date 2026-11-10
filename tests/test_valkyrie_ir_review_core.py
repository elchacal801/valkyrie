"""Regression tests for the review of the valkyrie-ir core in v0.2.0: what 'show' prints, times out of range,
'verify' on paths it cannot read, decompression limits, names from the evidence in messages, UTF-16 without a byte
order mark, rows under the wrong evidence, the copies of case.json, and 'case init' on a folder in use.

Fixtures: synthetic, built in the tests. Activity rows use the column names of SendGrid's support article on the
Email Activity CSV export (and names schema.ALIASES recognizes); Stats files follow the documented GET /v3/stats
response shape ([{date, stats: [{metrics}]}]). Every value is invented: .example domains, RFC 5737 addresses.
"""

import csv
import gzip
import json
import zipfile
from pathlib import Path

import duckdb
import pytest

from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import ingest
from valkyrie_ir.sendgrid.schema import map_columns, shown_name

OK = (0, 1)
T0 = 1791244800   # 2026-10-06T00:00:00Z
WINDOW = ["--filter", "all", "--requested-start", "2026-10-06T00:00:00Z", "--requested-end", "2026-10-06T01:00:00Z"]
HEADER = ["processed", "message_id", "event", "api_key_id", "email", "originating_ip", "subject", "from"]
CSV = ["--source", "sendgrid-activity-csv"]


def _row(i: int, **kw) -> list:
    r = {"processed": T0 + i, "message_id": f"m{i:04d}.filter0001.1.0", "event": "processed", "api_key_id": "KeyAbc123",
         "email": f"user{i}@harbor.example", "originating_ip": "192.0.2.10", "subject": "Your order",
         "from": "shop@sender.example"}
    r.update(kw)
    return [r[k] for k in HEADER]


def _case(tmp_path, name="case") -> Path:
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    return root


def _csv(path: Path, rows, header=None, encoding="utf-8", bom=False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    import io
    buf = io.StringIO(newline="")
    w = csv.writer(buf)
    w.writerow(header or HEADER)
    w.writerows(rows)
    data = buf.getvalue().encode(encoding)
    path.write_bytes((b"\xff\xfe" if bom else b"") + data)
    path.chmod(0o444)
    return path


def _stats(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps([{"date": "2026-10-06", "stats": [{"metrics": {"processed": 3, "requests": 3}}]},
                                {"date": "2026-10-07", "stats": [{"metrics": {"processed": 1, "requests": 1}}]}]))
    path.chmod(0o444)
    return path


def _entries(root) -> list[dict]:
    return json.loads((root / "case.json").read_text())["evidence"]


def _audit(root) -> list[dict]:
    return [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines() if x.strip()]


def _db(root):
    return duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"))


# ----- show ------------------------------------------------------------------------------------------------------

def test_show_prints_the_record_as_stored_and_says_what_it_is(tmp_path, capsys):
    root = _case(tmp_path)
    f = _csv(root / "evidence" / "a.csv", [_row(1, subject="Order \x1b[2J\u202e ready")])
    assert main(["intake", str(root), str(f), *CSV, *WINDOW]) in OK
    j = root / "evidence" / "b.json"
    j.write_text('[{"processed": 1791244802, "event": "processed", "email": "user2@harbor.example", '
                 '"score": 1.50, "big": 1e400, "zero": -0}]')
    j.chmod(0o444)
    assert main(["intake", str(root), str(j), "--source", "sendgrid-activity-json", *WINDOW]) in OK
    con = _db(root)
    rids = [r[0] for r in con.execute("SELECT record_id FROM sg_event ORDER BY evidence_id").fetchall()]
    raws = [r[0] for r in con.execute("SELECT CAST(raw AS VARCHAR) FROM sg_event ORDER BY evidence_id").fetchall()]
    con.close()
    capsys.readouterr()
    assert main(["show", str(root), rids[0][:12]]) == 0
    io = capsys.readouterr()
    # the store holds ESC as a JSON escape already; the override character is escaped for the terminal
    assert "\x1b" not in io.out and "\u202e" not in io.out and "\\u001B[2J\\u202e" in io.out
    assert json.loads(io.out)["record"] == json.loads(raws[0])
    assert "the CSV row as stored at intake" in io.err and "1 control or format character(s)" in io.err
    assert "verbatim" not in io.err
    assert main(["show", str(root), rids[1][:12]]) == 0
    io = capsys.readouterr()
    assert '"record": ' + raws[1] + "\n}" in io.out                  # the stored text itself, not written again
    assert '"big":1e400' in io.out and '"score":1.50' in io.out and '"zero":-0' in io.out
    assert "in canonical JSON (keys sorted, no white space, strings re-escaped)" in io.err
    assert _audit(root)[-1]["command"] == "show" and _audit(root)[-1]["result"] == {"record_id": rids[1]}


# ----- times out of range ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("opt,value", [("--collected-utc", "0001-01-01T00:00:00+05:00"),
                                       ("--requested-start", "0001-01-01T02:00:00+03:00"),
                                       ("--requested-end", "9999-12-31T23:59:30Z"),
                                       ("--requested-end", "9999-12-31T22:00:00-05:00")])
def test_a_time_outside_the_years_valkyrie_ir_handles_is_refused(tmp_path, capsys, opt, value):
    root = _case(tmp_path)
    f = _csv(root / "evidence" / "a.csv", [_row(1)])
    assert main(["intake", str(root), str(f), *CSV, "--filter", "all", opt, value]) == 3
    err = capsys.readouterr().err
    assert f"{opt}: {value!r} is outside the range of times valkyrie-ir handles" in err
    assert "0001-01-01T00:00:00Z to 9999-12-31T23:59:00Z" in err and _entries(root) == []
    assert main(["intake", str(root), str(f), *CSV, *WINDOW]) in OK
    assert main(["evidence", "annotate", str(root), "1", opt, value]) == 3
    assert "outside the range of times" in capsys.readouterr().err


def test_the_edges_of_the_range_and_years_before_1000():
    assert ingest.parse_utc("0001-01-01T00:00:00Z", "x") == "0001-01-01T00:00:00Z"
    assert ingest.parse_utc("9999-12-31T23:59:00.999Z", "x") == "9999-12-31T23:59:00Z"
    assert ingest.parse_utc("0999-06-01T12:00:00+02:00", "x") == "0999-06-01T10:00:00Z"
    assert ingest.parse_utc("2026-10-07 14:00", "x") == "2026-10-07T14:00:00Z"
    with pytest.raises(ingest.IntakeError, match="is not an ISO 8601 date-time"):
        ingest.parse_utc("yesterday", "x")


# ----- verify goes on past a path it cannot read ----------------------------------------------------------------

def test_verify_reports_a_path_that_became_a_directory_and_goes_on(tmp_path, capsys):
    root = _case(tmp_path)
    f = _csv(root / "evidence" / "a.csv", [_row(1), _row(2)])
    g = _csv(root / "evidence" / "b.csv", [_row(3)])
    assert main(["intake", str(root), str(f), str(g), *CSV, *WINDOW]) in OK
    assert main(["sendgrid", "report", str(root)]) in OK
    assert main(["verify", str(root)]) == 0
    f.unlink()
    f.mkdir()
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1]
    md.unlink()
    md.mkdir()
    con = _db(root)
    con.execute("UPDATE sg_event SET subject = 'Changed' WHERE evidence_id = 2")
    con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    out = capsys.readouterr().out
    assert "evidence 1: " in out and "a.csv is now a directory, not a file, so its SHA-256 cannot be checked" in out
    assert "Evidence 1: NOT CHECKED" in out and "Evidence 2: ok" in out
    assert f"recorded output reports/{md.name} is now a directory, not a file" in out
    assert "store: evidence 2: 1 record(s) fail the check of subject" in out      # the later checks still ran
    assert "Verification FAILED (3 problem(s))" in out


# ----- decompression limits --------------------------------------------------------------------------------------

def _gz(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wb", compresslevel=9) as fh:
        fh.write(data)
    path.chmod(0o444)
    return path


def test_a_gzip_file_over_the_decompression_limits_is_refused(tmp_path, capsys, monkeypatch):
    root = _case(tmp_path)
    rows = "\n".join(",".join(map(str, _row(i))) for i in range(1, 200)) + "\n"
    good = _gz(root / "evidence" / "good.csv.gz", (",".join(HEADER) + "\n" + rows).encode())
    bomb = _gz(root / "evidence" / "blank.csv.gz", (",".join(HEADER) + "\n").encode() + b"\n" * 40_000_000)
    assert bomb.stat().st_size * ingest.MAX_RATIO < 40_000_000
    assert main(["intake", str(root), str(bomb), *CSV, *WINDOW]) == 3
    err = capsys.readouterr().err
    assert "the gzip stream has a compression ratio above 1000" in err and _entries(root) == []
    assert main(["intake", str(root), str(good), *CSV, *WINDOW, "--max-uncompressed-gb", "0.000001"]) == 3
    err = capsys.readouterr().err
    assert "decompresses to more than 1,073 bytes" in err and "--max-uncompressed-gb" in err
    assert _entries(root) == []
    assert _db(root).execute("SELECT count(*) FROM sg_event").fetchone()[0] == 0
    # the same limits for an export in JSON and for Stats API JSON
    monkeypatch.setattr(ingest, "MAX_RATIO", 2)
    j = _gz(root / "evidence" / "export.json.gz", json.dumps([dict(zip(HEADER, _row(i))) for i in range(300)]).encode())
    assert main(["intake", str(root), str(j), "--source", "sendgrid-activity-json", *WINDOW]) == 3
    assert "compression ratio above 2" in capsys.readouterr().err
    monkeypatch.undo()
    assert main(["intake", str(root), str(good), str(j), "--source", "sendgrid-activity-csv", *WINDOW]) == 3
    assert [e["path"] for e in _entries(root)] == ["evidence/good.csv.gz"]     # the file before the failure stays
    assert main(["verify", str(root)]) == 0


def test_a_gzip_member_over_the_limits_refuses_the_zip(tmp_path, capsys):
    root = _case(tmp_path)
    z = root / "evidence" / "bulk.zip"
    z.parent.mkdir(parents=True, exist_ok=True)
    inner = gzip.compress((",".join(HEADER) + "\n").encode() + b"\n" * 20_000_000, 9)
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("a.csv", ",".join(HEADER) + "\n" + ",".join(map(str, _row(1))) + "\n")
        zf.writestr("b.csv.gz", inner)
    z.chmod(0o444)
    assert main(["intake", str(root), str(z), *CSV, *WINDOW]) == 3
    assert "the gzip stream has a compression ratio above 1000" in capsys.readouterr().err
    assert _entries(root) == [] and not list((root / "analysis" / "valkyrie" / "extracted").glob("*"))
    assert _db(root).execute("SELECT count(*) FROM sg_event").fetchone()[0] == 0


# ----- names from the evidence ----------------------------------------------------------------------------------

def test_a_zip_member_name_is_escaped_where_its_path_is_given(tmp_path, capsys):
    root = _case(tmp_path)
    z = root / "evidence" / "bulk.zip"
    z.parent.mkdir(parents=True, exist_ok=True)
    name = "export\x1b[2J\n\u202egnp.csv"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr(name, ",".join(HEADER) + "\n" + ",".join(map(str, _row(1))) + "\n")
        zf.writestr("notes\x07.txt", "read me\n")
    z.chmod(0o444)
    assert main(["intake", str(root), str(z), *CSV, *WINDOW]) == 1
    io = capsys.readouterr()
    for text in (io.out, io.err):
        assert "\x1b" not in text and "\u202e" not in text and "\x07" not in text
    es = _entries(root)
    assert es[0]["members"] == [name, "notes\x07.txt"]                       # as the zip gives them
    assert es[1]["path"] == "evidence/bulk.zip!export\\x1b[2J\\n\\u202egnp.csv" and es[1]["role"] == "parsed"
    assert es[2]["path"] == "evidence/bulk.zip!notes\\x07.txt" and es[2]["role"] == "member-not-parsed"
    assert "evidence/bulk.zip!export\\x1b[2J\\n\\u202egnp.csv [parsed]" in io.out
    assert main(["verify", str(root)]) == 0
    assert main(["sendgrid", "report", str(root)]) in OK
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    assert "\x1b" not in md and "\u202e" not in md


def test_column_names_are_escaped_in_messages(tmp_path, capsys):
    root = _case(tmp_path)
    odd = "note\x1b[31m"
    f = _csv(root / "evidence" / "a.csv", [["1791244801", "processed", "a", "b", "c"]],
             header=["processed", "event", odd, "Dup", "Dup"])
    assert main(["sendgrid", "inspect", str(f)]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "'note\\x1b[31m'" in out and "Repeated column names: Dup" in out
    assert main(["intake", str(root), str(f), *CSV, *WINDOW]) == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err and "Unmapped columns: 'note\\x1b[31m', Dup" in err
    assert shown_name("plain name") == "plain name" and shown_name("a\nb") == "'a\\nb'"
    assert shown_name("x" * 300) == "x" * 100 + "…"


def test_a_repeated_column_name_never_shares_a_key_with_another_column(tmp_path, capsys):
    assert ingest._json_keys(["a", "a", "a"]) == ["a", "a_2", "a_3"]
    assert ingest._json_keys(["a", "a", "a_2", "a"]) == ["a", "a_3", "a_2", "a_4"]
    root = _case(tmp_path)
    f = _csv(root / "evidence" / "a.csv", [["1791244801", "x1", "x2", "Real subject"]],
             header=["processed", "subject", "subject", "subject_2"])
    assert main(["intake", str(root), str(f), *CSV, "--map", "subject_2=subject", *WINDOW]) in OK
    con = _db(root)
    assert con.execute("SELECT subject, CAST(raw AS VARCHAR) FROM sg_event").fetchone() == \
        ("Real subject", '{"processed":"1791244801","subject":"x1","subject_3":"x2","subject_2":"Real subject"}')
    con.close()
    assert main(["verify", str(root)]) == 0


def test_a_column_left_out_with_map_does_not_hide_another_of_the_same_name():
    m, notes, _ = map_columns(["Email", "email", "processed"], {"Email": "-"})
    assert m["email"] == ("email", 1) and notes["Email"] == "left unmapped by --map"
    m, _notes, dups = map_columns(["Email", "email"], {})
    assert m["email"] == ("Email", 0) and dups == ["Email / email"]
    cols = [f"k{i}" for i in range(40000)] + ["processed"]
    m, notes, dups = map_columns(cols, {})                       # linear in the number of columns
    assert m["ts"] == ("processed", 40000) and len(notes) == 40001 and dups == []


# ----- UTF-16 without a byte order mark --------------------------------------------------------------------------

def test_utf16_without_a_byte_order_mark(tmp_path, capsys):
    root = _case(tmp_path)
    le = _csv(root / "evidence" / "le.csv", [_row(1, subject="Façade")], encoding="utf-16-le")
    assert main(["intake", str(root), str(le), *CSV, "--encoding", "utf-16", *WINDOW]) in OK
    assert _db(root).execute("SELECT subject FROM sg_event").fetchone() == ("Façade",)
    utf8 = _csv(root / "evidence" / "utf8.csv", [_row(2)])
    assert main(["intake", str(root), str(utf8), *CSV, "--encoding", "utf-16", *WINDOW]) == 3
    err = capsys.readouterr().err
    assert "not UTF-16: it has no UTF-16 byte order mark" in err and "UnicodeError" not in err
    assert main(["sendgrid", "inspect", str(utf8), "--encoding", "utf-16"]) == 3
    assert "not UTF-16" in capsys.readouterr().err
    be = _csv(root / "evidence" / "be.csv", [_row(3)], encoding="utf-16-be")
    assert main(["intake", str(root), str(be), *CSV, "--encoding", "utf-16", *WINDOW]) == 3
    assert "UTF-16 big-endian" in capsys.readouterr().err
    assert [e["path"] for e in _entries(root)] == ["evidence/le.csv"]
    d = ingest.Utf16Decoder()
    assert d.decode(b"{") == "" and d.decode(b"\x00") == "{" and d.order == "little-endian"
    assert ingest.Utf16Decoder().decode(b"\x00{\x00}", final=True) == "{}"
    with pytest.raises(ingest.NotUtf16):
        ingest.Utf16Decoder().decode(b"{}")


def test_a_zip_taken_in_again_with_utf16_parses_its_member_next_to_a_readme(tmp_path, capsys):
    root = _case(tmp_path)
    z = root / "evidence" / "export.zip"
    z.parent.mkdir(parents=True, exist_ok=True)
    recs = [dict(zip(HEADER, _row(i))) for i in range(1, 4)]
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("README.txt", "Exported for the ticket.\n")
        zf.writestr("events.json", json.dumps(recs).encode("utf-16"))
    z.chmod(0o444)
    J = ["--source", "sendgrid-activity-json"]
    assert main(["intake", str(root), str(z), *J, *WINDOW]) == 1
    assert [(e["role"], e.get("reason")) for e in _entries(root)[1:]] == [
        ("member-not-parsed", "content does not look like JSON for --source sendgrid-activity-json"),
        ("member-not-parsed", "UTF-16 encoded; intake the zip again with --encoding utf-16")]
    assert main(["intake", str(root), str(z), *J, "--encoding", "utf-16", *WINDOW]) == 1
    es = _entries(root)
    assert es[1]["role"] == "member-not-parsed" and es[1]["reason"].startswith("not UTF-16:")
    assert es[2]["role"] == "parsed" and es[2]["records_parsed"] == 3
    assert main(["verify", str(root)]) == 0


# ----- zip members and inspect: JSON after any amount of white space ---------------------------------------------

def test_json_is_told_by_its_first_character_after_any_white_space(tmp_path, capsys):
    root = _case(tmp_path)
    body = json.dumps([{"date": "2026-10-06", "stats": [{"metrics": {"processed": 3}}]},
                       {"date": "2026-10-07", "stats": [{"metrics": {"processed": 1}}]}])
    z = root / "evidence" / "stats.zip"
    z.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("stats.json", " \n" * 3000 + body)
        zf.writestr("blank.json", "\n" * 5000)
        zf.writestr("a.csv", ",".join(HEADER) + "\n")
    z.chmod(0o444)
    assert main(["intake", str(root), str(z), "--source", "sendgrid-stats-json"]) == 1
    es = _entries(root)
    assert es[1]["role"] == "parsed" and es[1]["stats_rows"] == 2
    assert (es[2]["role"], es[2]["reason"]) == ("member-not-parsed", "the member holds only white space")
    assert es[3]["reason"] == "content does not look like JSON for --source sendgrid-stats-json"
    # in an activity CSV intake, a JSON member names both JSON source types
    root2 = _case(tmp_path, "second")
    z2 = root2 / "evidence" / "mixed.zip"
    with zipfile.ZipFile(z2, "w") as zf:
        zf.writestr("events.json", " " * 6000 + json.dumps([dict(zip(HEADER, _row(1)))]))
    z2.chmod(0o444)
    assert main(["intake", str(root2), str(z2), *CSV, *WINDOW]) == 1
    reason = _entries(root2)[1]["reason"]
    assert "--source sendgrid-activity-json" in reason and "--source sendgrid-stats-json" in reason
    # 'sendgrid inspect' reads the same file as JSON however much white space leads it
    f = tmp_path / "padded.json"
    f.write_text(" \n" * 5000 + json.dumps([dict(zip(HEADER, _row(1)))]))
    capsys.readouterr()
    assert main(["sendgrid", "inspect", str(f)]) == 0
    assert "a JSON array of records" in capsys.readouterr().out


# ----- the store: rows under the wrong evidence, categories of an earlier build -----------------------------------

def test_rows_under_evidence_whose_intake_never_writes_their_table(tmp_path, capsys):
    root = _case(tmp_path)
    f = _csv(root / "evidence" / "a.csv", [_row(1), _row(2)])
    s = _stats(root / "evidence" / "stats.json")
    assert main(["intake", str(root), str(f), *CSV, *WINDOW]) in OK
    assert main(["intake", str(root), str(s), "--source", "sendgrid-stats-json"]) in OK
    assert main(["verify", str(root)]) == 0
    con = _db(root)
    con.execute("INSERT INTO sg_event SELECT * REPLACE (2 AS evidence_id) FROM sg_event WHERE ordinal = 1")
    con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    assert ("store: 1 sg_event row(s) for evidence 2 (sendgrid-stats-json), whose intake never writes that table: "
            "the store was changed after intake") in capsys.readouterr().out
    assert main(["sendgrid", "report", str(root)]) == 3
    err = capsys.readouterr().err
    assert "the evidence store does not match the manifest, so no report was written" in err
    assert "whose intake never writes that table" in err
    assert not list((root / "reports").glob("*"))


def test_categories_stored_by_an_earlier_build_are_rewritten_by_the_next_intake(tmp_path, capsys):
    root = _case(tmp_path)
    header = HEADER + ["category"]
    f = _csv(root / "evidence" / "a.csv", [_row(1) + ["promo"], _row(2) + ['["a", "b"]'], _row(3) + [""]],
             header=header)
    assert main(["intake", str(root), str(f), *CSV, *WINDOW]) in OK
    con = _db(root)
    assert [r[0] for r in con.execute("SELECT category FROM sg_event ORDER BY ordinal").fetchall()] == \
        ['["promo"]', '["a","b"]', ""]
    con.execute("UPDATE sg_event SET category = 'promo' WHERE ordinal = 1")     # the cell as an earlier build kept it
    con.close()
    assert main(["verify", str(root)]) == 0                                     # accepted until the next intake
    g = _csv(root / "evidence" / "b.csv", [_row(9) + ["promo"]], header=header)
    assert main(["intake", str(root), str(g), *CSV, *WINDOW]) in OK
    assert _audit(root)[-1]["result"]["categories_rewritten"] == 1
    con = _db(root)
    assert con.execute("SELECT category FROM sg_event WHERE evidence_id = 1 AND ordinal = 1").fetchone() == \
        ('["promo"]',)
    con.close()
    assert main(["verify", str(root)]) == 0


# ----- the copies of case.json, and a folder in use -------------------------------------------------------------

def test_logs_manifests_keeps_the_last_recorded_case_json_only(tmp_path):
    root = _case(tmp_path)
    for i in range(4):
        f = _csv(root / "evidence" / f"a{i}.csv", [_row(10 * i + 1)])
        assert main(["intake", str(root), str(f), *CSV, *WINDOW]) in OK
    assert main(["evidence", "annotate", str(root), "1", "--note", "first slice"]) == 0
    copies = list((root / "logs" / "manifests").glob("*.json"))
    assert len(copies) == 1
    assert copies[0].read_bytes() == (root / "case.json").read_bytes()
    assert copies[0].stem == Case.open(root).manifest_sha256()
    assert main(["verify", str(root)]) == 0


def test_case_init_refuses_a_folder_whose_output_directories_hold_files(tmp_path, capsys):
    old = _case(tmp_path, "old")
    new = tmp_path / "new"
    (new / "logs").mkdir(parents=True)
    (new / "logs" / "valkyrie-audit.jsonl").write_bytes((old / "logs" / "valkyrie-audit.jsonl").read_bytes())
    assert main(["case", "init", str(new)]) == 3
    assert "is not empty (logs/)" in capsys.readouterr().err and not (new / "case.json").exists()
    empty = tmp_path / "empty"
    for d in ("evidence", "analysis/valkyrie", "reports", "logs"):
        (empty / d).mkdir(parents=True)
    (empty / "evidence" / "a.csv").write_text("processed\n")
    assert main(["case", "init", str(empty)]) == 0                # empty output directories and evidence are fine
