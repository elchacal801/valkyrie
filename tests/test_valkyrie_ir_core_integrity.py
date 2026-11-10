"""Integrity of a case across commands: the case lock is taken before the manifest is read, an interruption is
never recorded as a property of a file, 'verify' compares the stored activity and statistics rows with the evidence
files again, and the audit log is checked before a command changes anything.

Fixtures: schema-derived, not captures. The activity records use the Email Activity CSV column names and the
statistics file has the documented GET /v3/stats shape; every value is invented (.example domains, RFC 5737
addresses).
"""

import contextlib
import gzip
import io
import json
import os
import signal
import subprocess
import sys
import zipfile
from pathlib import Path

import duckdb
import pytest

from valkyrie_ir import audit, cli
from valkyrie_ir import case as case_mod
from valkyrie_ir.case import Case, manifest_damage
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import activity_json, ingest

T0 = 1791244800   # 2026-10-06T00:00:00Z
WINDOW = ["--filter", "all", "--requested-start", "2026-10-06T00:00:00Z", "--requested-end", "2026-10-06T01:00:00Z"]
HEADER = "processed,message_id,event,api_key_id,email,originating_ip,subject,from\n"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = main([str(a) for a in argv])
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def new_case(tmp_path: Path, name: str = "case") -> Path:
    root = tmp_path / name
    assert run("case", "init", root)[0] == 0
    return root


def rec(i: int, **kw) -> dict:
    r = {"processed": T0 + i, "message_id": f"m{i:04d}.filter0001.1.0", "event": "processed",
         "api_key_id": "KeyAbc123", "email": f"user{i}@harbor.example", "originating_ip": "192.0.2.10",
         "subject": "Your order", "from": "shop@sender.example"}
    r.update(kw)
    return r


def csv_line(i: int, subject: str = "Your order") -> str:
    return f"{T0 + i},m{i:04d}.filter0001.1.0,processed,KeyAbc123,user{i}@harbor.example,192.0.2.10,{subject}," \
           f"shop@sender.example\n"


def write(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    return path


def stats_body(days: int = 3) -> str:
    return json.dumps([{"date": f"2026-10-{6 + d:02d}", "stats": [{"metrics": {"processed": 10 + d, "delivered": 9}}]}
                       for d in range(days)])


def db(root: Path, sql: str, params=None):
    con = duckdb.connect(str(root / "analysis/valkyrie/evidence.duckdb"))
    try:
        cur = con.execute(sql, params or [])
        try:
            return cur.fetchall()
        except duckdb.Error:
            return None
    finally:
        con.execute("CHECKPOINT")
        con.close()


def problems(root: Path) -> tuple[int, list[str]]:
    rc, out, _err = run("verify", root)
    return rc, [line for line in out.splitlines() if line.startswith("PROBLEM")]


def manifest(root: Path) -> dict:
    return json.loads((root / "case.json").read_text(encoding="utf-8"))


def log_path(root: Path) -> Path:
    return root / "logs" / "valkyrie-audit.jsonl"


def intake_csv(root: Path, name: str = "a.csv", n: int = 5, extra: str = "") -> Path:
    first = 10 * sum(map(ord, name)) % 3000   # files with different names hold different records
    p = write(root / "evidence" / name, HEADER + "".join(csv_line(first + i) for i in range(n)) + extra)
    rc, _out, err = run("intake", root, p, "--source", "sendgrid-activity-csv", *WINDOW)
    assert rc in (0, 1), err
    return p


# ----- the lock is taken before the manifest is read -------------------------------------------------------------

def test_a_command_reads_the_manifest_after_it_holds_the_lock(tmp_path, monkeypatch):
    root = new_case(tmp_path)
    intake_csv(root, "a.csv")
    real = cli._acquire
    seen = {}

    def acquire_after_another_command(case):
        # another command finishes between this command's first read of case.json and its lock
        if not seen:
            seen["first_read"] = len(case.evidence)
            intake_csv(root, "b.csv")
        return real(case)

    monkeypatch.setattr(cli, "_acquire", acquire_after_another_command)
    case = cli._open_for_write(root)
    try:
        assert seen["first_read"] == 1
        assert [e["path"] for e in case.evidence] == ["evidence/a.csv", "evidence/b.csv"]
        assert case.next_evidence_id() == 3
    finally:
        cli._release_all()


def test_the_lock_is_held_from_the_open_to_the_end_of_the_command_and_nests(tmp_path):
    fcntl = pytest.importorskip("fcntl")
    root = new_case(tmp_path)
    lock = root / "logs" / ".valkyrie.lock"
    case = cli._open_for_write(root)
    try:
        with open(lock, "a+") as f, pytest.raises(BlockingIOError):
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        with cli.case_lock(case):          # nested: does not wait for itself
            with cli.case_lock(case):
                pass
        with open(lock, "a+") as f, pytest.raises(BlockingIOError):   # still held after the nested uses
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        cli._release_all()
    with open(lock, "a+") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        # a command refuses while another process holds the lock, and changes nothing
        before = (root / "case.json").read_bytes(), log_path(root).read_bytes()
        p = subprocess.run([sys.executable, "-m", "valkyrie_ir.cli", "verify", str(root)], capture_output=True,
                           text=True, env=dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path)))
        assert p.returncode == 3 and "another valkyrie-ir command is running" in p.stderr
        assert before == ((root / "case.json").read_bytes(), log_path(root).read_bytes())
    # every command releases the lock when it ends, also one that fails
    assert run("verify", root)[0] == 0
    assert run("show", root, "0000000000")[0] == 3
    assert cli._HELD == {}
    with open(lock, "a+") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_two_intakes_started_together_both_stay_in_the_case(tmp_path):
    root = new_case(tmp_path)
    files = [write(root / "evidence" / f"{n}.csv", HEADER + "".join(csv_line(i + k * 1000) for i in range(20000)))
             for k, n in enumerate("ab")]
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))
    procs = [subprocess.Popen([sys.executable, "-m", "valkyrie_ir.cli", "intake", str(root), str(f), "--source",
                               "sendgrid-activity-csv", *WINDOW], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, env=env) for f in files]
    results = [(p.wait(), p.stderr.read()) for p in procs]
    for p in procs:
        p.stdout.close()
        p.stderr.close()
    refused = [err for rc, err in results if rc == 3]
    assert all("another valkyrie-ir command is running" in err for err in refused)
    for f, (rc, _err) in zip(files, results):   # the one that was refused runs again
        if rc == 3:
            assert run("intake", root, f, "--source", "sendgrid-activity-csv", *WINDOW)[0] in (0, 1)
    assert sorted(e["path"] for e in manifest(root)["evidence"]) == ["evidence/a.csv", "evidence/b.csv"]
    assert sorted(e["evidence_id"] for e in manifest(root)["evidence"]) == [1, 2]
    assert db(root, "SELECT evidence_id, count(*) FROM sg_event GROUP BY 1 ORDER BY 1") == [(1, 20000), (2, 20000)]
    assert problems(root) == (0, [])


def test_verify_reports_a_recorded_intake_whose_file_the_manifest_no_longer_lists(tmp_path):
    root = new_case(tmp_path)
    intake_csv(root, "a.csv")
    intake_csv(root, "b.csv", n=7)
    assert problems(root) == (0, [])
    # case.json as a command that had read it before the second intake would write it back, recorded like any other
    case = Case.open(root)
    case.data["evidence"] = [e for e in case.evidence if e["path"] != "evidence/a.csv"]
    case.save()
    cli._audit(case, "evidence annotate", ["evidence", "annotate"], outputs=cli._outputs(case, [case.manifest_path]))
    rc, found = problems(root)
    assert rc == 1
    assert any("entry 2 records the intake of 1 file(s) that the manifest does not list" in p
               and "evidence/a.csv" in p for p in found)


# ----- an interruption is not a property of the file -------------------------------------------------------------

def _zip(path: Path, members: dict) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return path


def test_a_signal_during_a_zip_members_read_is_not_recorded_as_not_parsed(tmp_path, monkeypatch):
    root = new_case(tmp_path)
    z = _zip(root / "evidence" / "z.zip", {f"m{k}.csv": HEADER + "".join(csv_line(i + 100 * k) for i in range(5))
                                           for k in range(3)})
    real = ingest._read_csv_table
    calls = []

    def interrupted_on_the_second_member(con, *a, **kw):
        calls.append(1)
        if len(calls) == 2:
            cli._SIGNAL[0] = signal.SIGTERM
            raise duckdb.InterruptException("INTERRUPT Error: Interrupted!")
        return real(con, *a, **kw)

    monkeypatch.setattr(ingest, "_read_csv_table", interrupted_on_the_second_member)
    rc, _out, err = run("intake", root, z, "--source", "sendgrid-activity-csv", *WINDOW)
    assert rc == 128 + signal.SIGTERM and "interrupted by signal" in err
    assert manifest(root)["evidence"] == []
    monkeypatch.setattr(ingest, "_read_csv_table", real)
    assert problems(root) == (0, [])
    rc, out, err = run("intake", root, z, "--source", "sendgrid-activity-csv", *WINDOW)
    assert rc in (0, 1), err
    assert [e["role"] for e in manifest(root)["evidence"]] == ["container", "parsed", "parsed", "parsed"]


def test_duckdb_reporting_an_interrupted_query_ends_the_command_as_interrupted(tmp_path, monkeypatch):
    root = new_case(tmp_path)
    p = write(root / "evidence" / "a.csv", HEADER + csv_line(1))

    def interrupted(con, *a, **kw):
        raise duckdb.InterruptException("INTERRUPT Error: Interrupted!")

    monkeypatch.setattr(ingest, "_read_csv_table", interrupted)
    rc, _out, err = run("intake", root, p, "--source", "sendgrid-activity-csv", *WINDOW)
    assert rc == 130 and err.strip().splitlines()[-1] == "interrupted"
    assert manifest(root)["evidence"] == []


def test_ctrl_c_has_a_handler_and_any_error_after_a_signal_exits_as_interrupted(tmp_path, monkeypatch):
    root = new_case(tmp_path)
    seen = {}

    def cmd(args):
        seen["handler"] = signal.getsignal(signal.SIGINT)
        cli._SIGNAL[0] = signal.SIGINT
        raise case_mod.CaseError("evidence/a.csv: DuckDB could not read the CSV: INTERRUPT Error: Interrupted!")

    monkeypatch.setattr(cli, "cmd_verify", cmd)
    rc, _out, err = run("verify", root)
    assert rc == 130 and err.strip() == "interrupted"
    assert seen["handler"] not in (signal.default_int_handler, signal.SIG_DFL, signal.SIG_IGN)
    assert signal.getsignal(signal.SIGINT) != seen["handler"]   # restored when the command ends


def test_ctrl_c_during_an_intake_exits_130_and_leaves_a_case_that_verifies(tmp_path):
    root = new_case(tmp_path)
    p = root / "evidence" / "big.jsonl"
    with open(p, "w", encoding="utf-8") as f:
        for i in range(300_000):
            f.write(json.dumps(rec(i % 3000, message_id=f"j{i}.f.1")) + "\n")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))
    proc = subprocess.Popen([sys.executable, "-m", "valkyrie_ir.cli", "intake", str(root), str(p), "--source",
                             "sendgrid-activity-json", *WINDOW], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env=env)
    import time
    for _ in range(200):   # until the intake is reading the file
        if (root / "analysis/valkyrie/work").is_dir() and any((root / "analysis/valkyrie/work").iterdir()):
            break
        time.sleep(0.02)
    proc.send_signal(signal.SIGINT)
    _out, err = proc.communicate()
    assert proc.returncode == 130, err
    assert err.strip().splitlines()[-1] == "interrupted"
    assert manifest(root)["evidence"] == []
    assert not any((root / "analysis/valkyrie/work").iterdir())
    assert problems(root) == (0, [])


def test_the_skip_note_counts_the_members_still_not_parsed(tmp_path):
    root = new_case(tmp_path)
    z = _zip(root / "evidence" / "z.zip", {"m0.csv": HEADER + csv_line(1), "README.txt": "about this export\n"})
    assert run("intake", root, z, "--source", "sendgrid-activity-csv", *WINDOW)[0] == 1
    rc, _out, err = run("intake", root, z, "--source", "sendgrid-activity-csv", *WINDOW)
    assert "1 member(s) are still not parsed (evidence 3)" in err and "no member is left unparsed" not in err
    z2 = _zip(root / "evidence" / "y.zip", {"m1.csv": HEADER + csv_line(2)})
    assert run("intake", root, z2, "--source", "sendgrid-activity-csv", *WINDOW)[0] in (0, 1)
    rc, _out, err = run("intake", root, z2, "--source", "sendgrid-activity-csv", *WINDOW)
    assert "no member is left unparsed" in err


# ----- verify compares the stored rows with the evidence file again ----------------------------------------------

def _full_case(tmp_path: Path) -> Path:
    """An activity CSV with a rejected line, an activity JSON export with a record without a timestamp and a line
    that is not JSON, and a statistics file."""
    root = new_case(tmp_path)
    bad_csv = '1791244900,"unclosed,processed\n'
    write(root / "evidence" / "a.csv", HEADER + "".join(csv_line(i) for i in range(6)) + bad_csv)
    lines = [json.dumps(rec(i)) for i in range(6)]
    lines.insert(2, json.dumps({"event": "open", "email": "nots@harbor.example"}))
    lines.insert(4, "{not json")
    write(root / "evidence" / "b.jsonl", "\n".join(lines) + "\n")
    write(root / "evidence" / "s.json", stats_body())
    assert run("intake", root, root / "evidence/a.csv", "--source", "sendgrid-activity-csv", *WINDOW,
               "--accept-unaccounted-lines")[0] == 1
    assert run("intake", root, root / "evidence/b.jsonl", "--source", "sendgrid-activity-json", *WINDOW)[0] == 1
    assert run("intake", root, root / "evidence/s.json", "--source", "sendgrid-stats-json")[0] in (0, 1)
    return root


def test_an_untouched_case_of_every_core_source_type_verifies(tmp_path):
    root = _full_case(tmp_path)
    assert db(root, "SELECT evidence_id, count(*) FROM sg_event GROUP BY 1 ORDER BY 1") == [(1, 6), (2, 6)]
    assert db(root, "SELECT evidence_id, count(*) FROM sg_reject GROUP BY 1 ORDER BY 1") == [(1, 1), (2, 2)]
    assert problems(root) == (0, [])


def test_verify_catches_a_changed_statistics_value(tmp_path):
    root = _full_case(tmp_path)
    db(root, "UPDATE sg_stats SET value = 15 WHERE metric = 'processed' AND day = DATE '2026-10-06'")
    rc, found = problems(root)
    assert rc == 1 and any("evidence 3: the stored statistics values are not the ones its file gives (1 with "
                           "another value, 0 missing, 0 that the file does not give)" in p for p in found)


def test_verify_catches_a_statistics_row_moved_to_another_day(tmp_path):
    root = _full_case(tmp_path)
    db(root, "UPDATE sg_stats SET day = DATE '2026-11-01' WHERE metric = 'delivered' AND day = DATE '2026-10-06'")
    rc, found = problems(root)
    assert rc == 1 and any("1 missing, 1 that the file does not give" in p for p in found)


@pytest.mark.parametrize("eid", [1, 2], ids=["csv", "json"])
def test_verify_catches_a_record_changed_consistently_in_the_store(tmp_path, eid):
    root = _full_case(tmp_path)
    db(root, """UPDATE sg_event SET raw = json_merge_patch(raw, '{"email":"evil@attacker.example","subject":"Planted"}')
                WHERE evidence_id = ? AND ordinal = 1""", [eid])
    db(root, """UPDATE sg_event SET row_sha256 = sha256(CAST(raw AS VARCHAR)), email = 'evil@attacker.example',
                       email_domain = 'attacker.example', subject = 'Planted'
                WHERE evidence_id = ? AND ordinal = 1""", [eid])
    rc, found = problems(root)
    assert rc == 1
    mine = [p for p in found if f"evidence {eid}:" in p]
    assert len(mine) == 1 and "not the" in mine[0] and "its file gives" in mine[0], found


@pytest.mark.parametrize("eid", [1, 2], ids=["csv", "json"])
def test_verify_catches_changed_rejected_records(tmp_path, eid):
    root = _full_case(tmp_path)
    db(root, "UPDATE sg_reject SET csv_line = 'replaced' WHERE evidence_id = ?", [eid])
    rc, found = problems(root)
    assert rc == 1 and any(f"evidence {eid}: the stored" in p and "its file gives" in p for p in found), found


def test_verify_reads_gzip_cp1252_and_utf16_files_again(tmp_path):
    root = new_case(tmp_path)
    body = HEADER + "".join(csv_line(i, subject="Café €") for i in range(4))
    write(root / "evidence" / "g.csv.gz", gzip.compress(body.encode("utf-8"), mtime=0))
    write(root / "evidence" / "w.csv", body.encode("cp1252"))
    write(root / "evidence" / "u.csv", body.encode("utf-16"))
    wrapped = json.dumps({"records": [rec(i) for i in range(4)], "took": 1.5})
    write(root / "evidence" / "wr.json", wrapped)
    assert run("intake", root, root / "evidence/g.csv.gz", "--source", "sendgrid-activity-csv", *WINDOW)[0] in (0, 1)
    assert run("intake", root, root / "evidence/w.csv", "--source", "sendgrid-activity-csv", *WINDOW,
               "--encoding", "cp1252")[0] in (0, 1)
    assert run("intake", root, root / "evidence/u.csv", "--source", "sendgrid-activity-csv", *WINDOW,
               "--encoding", "utf-16")[0] in (0, 1)
    assert run("intake", root, root / "evidence/wr.json", "--source", "sendgrid-activity-json", *WINDOW,
               "--records-key", "records")[0] in (0, 1)
    assert db(root, "SELECT evidence_id, count(*) FROM sg_event GROUP BY 1 ORDER BY 1") == [(1, 4), (2, 4), (3, 4),
                                                                                             (4, 4)]
    assert problems(root) == (0, [])
    for eid in (1, 2, 3, 4):
        db(root, """UPDATE sg_event SET raw = json_merge_patch(raw, '{"subject":"Planted"}') WHERE evidence_id = ?
                    AND ordinal = 2""", [eid])
        db(root, """UPDATE sg_event SET row_sha256 = sha256(CAST(raw AS VARCHAR)), subject = 'Planted'
                    WHERE evidence_id = ? AND ordinal = 2""", [eid])
    rc, found = problems(root)
    assert rc == 1 and all(any(f"evidence {eid}:" in p and "its file gives" in p for p in found)
                           for eid in (1, 2, 3, 4)), found
    assert not list(Path(root / "analysis/valkyrie/work").glob("*")) if (root / "analysis/valkyrie/work").is_dir() \
        else True


# ----- the audit log is checked before a command changes anything ------------------------------------------------

def _state(root: Path):
    rows = db(root, "SELECT count(*) FROM sg_event") if (root / "analysis/valkyrie/evidence.duckdb").exists() else None
    return (root / "case.json").read_bytes(), log_path(root).read_bytes() if log_path(root).exists() else None, rows


@pytest.mark.parametrize("damage, said", [
    (lambda raw: raw[:-1], "does not end with a line break"),
    (lambda raw: raw[:-20], "does not end with a line break"),
    (lambda raw: b"", "is empty"),
    (lambda raw: b"\n\n  \n", "is empty"),
    (lambda raw: None, "is missing"),
    (lambda raw: raw + b"1\n", "is not a valid entry"),
])
def test_a_log_that_cannot_be_continued_stops_a_command_before_it_changes_the_case(tmp_path, damage, said):
    root = new_case(tmp_path)
    intake_csv(root, "a.csv")
    new = damage(log_path(root).read_bytes())
    if new is None:
        log_path(root).unlink()
    else:
        log_path(root).write_bytes(new)
    p = write(root / "evidence" / "b.csv", HEADER + csv_line(50))
    before = _state(root)
    for argv in (("intake", root, p, "--source", "sendgrid-activity-csv", *WINDOW), ("sendgrid", "report", root),
                 ("evidence", "annotate", root, 1, "--note", "x")):
        rc, _out, err = run(*argv)
        assert rc == 3 and said in err, (argv[0], rc, err)
        assert _state(root) == before
    assert not list((root / "reports").iterdir())
    rc, _out, err = run("case", "repair", root)
    assert rc == 3 and _state(root) == before


def test_verify_reports_a_log_without_its_final_line_break(tmp_path):
    root = new_case(tmp_path)
    intake_csv(root, "a.csv")
    log_path(root).write_bytes(log_path(root).read_bytes()[:-1])
    rc, found = problems(root)
    assert rc == 1 and any("the last line does not end with a line break" in p for p in found)


@pytest.mark.parametrize("line, said", [
    (b"1\n", "it holds a number, not an object"),
    (b"[]\n", "it holds a list, not an object"),
    (b"null\n", "it holds null, not an object"),
    (b"{}\n", "it has no integer 'seq'"),
    (b'{"seq": 7, "hash": "x"}\n', "it has no 'prev_hash' string"),
    (b'{"seq": 7, "hash": "x", "prev_hash": "y", "command": "intake", "outputs": [5]}\n', "its 'outputs' holds"),
    (b'{"seq": 7, "hash": "x", "prev_hash": "y", "command": "intake", "inputs": 3}\n', "its 'inputs' is not a list"),
    (b"\xff\xfe\n", "not valid UTF-8"),
])
def test_a_log_line_that_is_not_an_entry_is_reported_by_line_and_never_unexpected(tmp_path, line, said):
    root = new_case(tmp_path)
    intake_csv(root, "a.csv")
    log_path(root).write_bytes(log_path(root).read_bytes() + line)
    rc, out, err = run("verify", root)
    assert rc == 1, err
    assert f"PROBLEM: audit log: line 3: " in out and said in out
    assert "Audit head: entry 2" in out          # the other checks go on with the lines that are entries
    assert "SHA-256" not in err
    for argv in (("sendgrid", "report", root), ("show", root, "0000000000"), ("case", "repair", root),
                 ("sendgrid", "recipients", root, "--include-personal-data")):
        rc, _out, err = run(*argv)
        assert rc == 3 and "unexpected" not in err, (argv, rc, err)
    assert audit.entry_problem({"seq": 1, "hash": "a", "prev_hash": "b", "command": "c"}) is None
    with pytest.raises(audit.AuditError):
        audit.entries(log_path(root))
    assert len(audit.entries(log_path(root), skip_invalid=True)) == 2


def test_a_junk_line_between_entries_is_one_problem_and_the_chain_after_it_is_still_checked(tmp_path):
    root = new_case(tmp_path)
    intake_csv(root, "a.csv")
    lines = log_path(root).read_bytes().splitlines(keepends=True)
    log_path(root).write_bytes(lines[0] + b"\xff\n" + lines[1])
    ok, n, found = audit.verify(log_path(root))
    assert (ok, n) == (False, 2) and found == ["line 2: not valid UTF-8"]


# ----- arguments and files that cannot be recorded --------------------------------------------------------------

def test_a_file_name_that_is_not_utf8_is_refused_before_anything_changes(tmp_path):
    root = new_case(tmp_path)
    before = _state(root)
    name = os.fsdecode(b"bad\xff.csv")
    try:
        (root / "evidence" / name).write_text(HEADER + csv_line(1), encoding="utf-8")
    except (OSError, UnicodeError):
        pytest.skip("the file system does not take a name that is not UTF-8")
    rc, _out, err = run("intake", root, root / "evidence" / name, "--source", "sendgrid-activity-csv", *WINDOW)
    assert rc == 3 and "argument 3 is not valid UTF-8" in err and "Nothing was changed" in err
    assert _state(root) == before
    assert problems(root)[0] == 0


@pytest.mark.parametrize("value", ["inf", "nan", "-1", "0", "x"])
def test_max_uncompressed_gb_must_be_a_finite_positive_number(tmp_path, value):
    root = new_case(tmp_path)
    p = write(root / "evidence" / "a.csv", HEADER + csv_line(1))
    rc, _out, err = run("intake", root, p, "--source", "sendgrid-activity-csv", f"--max-uncompressed-gb={value}")
    assert rc == 2 and "--max-uncompressed-gb" in err


def test_a_statistics_gz_is_read_through_the_decompression_limits(tmp_path):
    root = new_case(tmp_path)
    big = json.dumps([{"date": "2026-10-06", "stats": [{"metrics": {"processed": 1}}], "pad": " " * 3_000_000}])
    p = write(root / "evidence" / "s.json.gz", gzip.compress(big.encode("utf-8"), mtime=0))
    rc, _out, err = run("intake", root, p, "--source", "sendgrid-stats-json", "--max-uncompressed-gb", "0.001")
    assert rc == 3 and "--max-uncompressed-gb" in err
    assert manifest(root)["evidence"] == []
    ok = write(root / "evidence" / "ok.json.gz", gzip.compress(stats_body().encode("utf-8"), mtime=0))
    assert run("intake", root, ok, "--source", "sendgrid-stats-json")[0] in (0, 1)
    assert problems(root) == (0, [])


# ----- zip members -----------------------------------------------------------------------------------------------

def test_a_zip_of_folders_and_stubs_only_leaves_no_extraction_directory(tmp_path):
    root = new_case(tmp_path)
    z = root / "evidence" / "z.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("folder/", "")
        zf.writestr("__MACOSX/._a.csv", "stub")
    rc, _out, err = run("intake", root, z, "--source", "sendgrid-activity-csv", *WINDOW)
    assert rc in (0, 1), err
    assert not any((root / "analysis/valkyrie/extracted").glob("*"))
    assert problems(root) == (0, [])


def test_a_zip_member_with_a_name_as_long_as_a_file_name_can_be_is_read(tmp_path):
    root = new_case(tmp_path)
    name = "m" * 251 + ".csv"
    z = _zip(root / "evidence" / "z.zip", {name: HEADER + csv_line(1)})
    rc, out, err = run("intake", root, z, "--source", "sendgrid-activity-csv", *WINDOW)
    assert rc in (0, 1), err
    assert [e["role"] for e in manifest(root)["evidence"]] == ["container", "parsed"]
    assert problems(root) == (0, [])


# ----- case repair and a damaged manifest ------------------------------------------------------------------------

def test_repair_reports_and_records_an_evidence_directory_that_was_not_recorded(tmp_path):
    root = new_case(tmp_path)
    intake_csv(root, "a.csv")
    m = manifest(root)
    m.setdefault("evidence_dirs", []).append(str(tmp_path / "outside"))
    (root / "case.json").write_text(json.dumps(m, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    rc, out, _err = run("case", "repair", root, "--dry-run")
    assert rc == 1 and "Would: case.json lists the evidence directory" in out
    rc, out, _err = run("case", "repair", root)
    assert rc == 1 and "Nothing to repair" not in out and "Repair recorded in the audit log" in out
    last = audit.entries(log_path(root))[-1]
    assert last["command"] == "case repair" and last["result"]["evidence_dirs_not_recorded"] == [str(tmp_path /
                                                                                                    "outside")]
    assert problems(root) == (0, [])
    assert run("case", "repair", root)[0] == 0


def test_repair_reports_a_manifest_that_differs_only_in_its_text(tmp_path):
    root = new_case(tmp_path)
    intake_csv(root, "a.csv")
    (root / "case.json").write_text(json.dumps(manifest(root)), encoding="utf-8")
    rc, out, _err = run("case", "repair", root)
    assert rc == 1 and "its text differs" in out and "Nothing to repair" not in out
    assert problems(root) == (0, [])


@pytest.mark.parametrize("key, value, said", [
    ("sha256", ["a"], "has sha256"), ("sha256", 5, "has sha256"), ("realpath", 5, "has realpath"),
    ("realpath", "a\x00b", "has realpath"), ("path", "a\x00b", "NUL character"),
    ("records_parsed", "x", "has records_parsed"), ("column_map", [1], "has column_map"),
    ("header", 3, "has header"), ("sidecars", "x", "has sidecars"), ("sidecars", [1], "has sidecars"),
    ("extracted_path", 7, "has extracted_path"), ("column_positions", {"ts": "0"}, "has column_positions"),
])
def test_a_manifest_with_a_value_of_the_wrong_kind_is_refused_with_a_reason(tmp_path, key, value, said):
    root = new_case(tmp_path)
    intake_csv(root, "a.csv")
    m = manifest(root)
    assert manifest_damage(m) == []
    m["evidence"][0][key] = value
    (root / "case.json").write_text(json.dumps(m, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    assert any(said in d for d in manifest_damage(m))
    for argv in (("verify", root), ("sendgrid", "report", root), ("case", "repair", root),
                 ("intake", root, root / "evidence/a.csv", "--source", "sendgrid-activity-csv")):
        rc, _out, err = run(*argv)
        assert rc == 3 and "is not a valkyrie-ir case manifest" in err and said in err, (argv[0], rc, err)


@pytest.mark.parametrize("change, said", [
    (lambda m: m.__setitem__("evidence_dirs", 5), "'evidence_dirs' is not a list of strings"),
    (lambda m: m.__setitem__("evidence_dirs", [1, None]), "'evidence_dirs' is not a list of strings"),
    (lambda m: m.pop("case_id"), "no 'case_id' string"),
    (lambda m: m["evidence"].append(dict(m["evidence"][0])), "evidence_id 1 is given to more than one entry"),
])
def test_a_manifest_damaged_at_the_top_level_is_refused_with_a_reason(tmp_path, change, said):
    root = new_case(tmp_path)
    intake_csv(root, "a.csv")
    m = manifest(root)
    change(m)
    (root / "case.json").write_text(json.dumps(m, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for argv in (("verify", root), ("sendgrid", "report", root), ("case", "repair", root)):
        rc, _out, err = run(*argv)
        assert rc == 3 and said in err, (argv[0], rc, err)


# ----- reading JSON ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("number", ["1.5", "1e5", "1E+5", "12.5e-3", "-0.25"])
def test_a_number_cut_by_the_end_of_a_chunk_is_read_whole(tmp_path, number, monkeypatch):
    root = new_case(tmp_path)
    recs = ",\n".join(json.dumps(rec(i)) for i in range(20))
    head = '{"records":[' + recs + '],"took":'
    # every place the first chunk can end inside the number
    for cut in range(1, len(number)):
        data = head + number + "}\n"
        size = len(head.encode("utf-8")) + cut
        p = write(tmp_path / f"n{cut}.json", data)

        def chunks(path, comp, label, _size=size, _data=data.encode("utf-8")):
            yield _data[:_size]
            yield _data[_size:]

        monkeypatch.setattr(activity_json, "_chunks", chunks)
        assert activity_json._shape(p, "none", "x", "records") == "wrapper"
        got = [n for n, _v, _d, rej in activity_json.staged(p, "none", "x", "wrapper", "records", {}) if not rej]
        assert len(got) == 20, (number, cut)


def test_inspect_names_the_encoding_option_for_a_utf16_file(tmp_path):
    for name, text in (("u.json", json.dumps([rec(1)])), ("u.csv", HEADER + csv_line(1))):
        p = write(tmp_path / name, text.encode("utf-16"))
        rc, out, err = run("sendgrid", "inspect", p)
        assert rc == 3 and "--encoding utf-16" in err and "UTF-16 byte order mark" in err
        rc, out, err = run("sendgrid", "inspect", p, "--encoding", "utf-16")
        assert rc == 0, err
