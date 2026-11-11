"""The audit checkpoint: every entry this version writes records the SHA-256 of case.json as the log records it and
the entry that recorded it, so that a command which changes a case reads the last entry instead of the whole log; a
log whose last entry has none (written by an earlier version) is read through, and a checkpoint is never trusted
against case.json or the log.

Fixtures: schema-derived, not captures, except the released case (tests/fixtures/sendgrid/released/, a capture of
what 0.2.0.dev1 wrote, whose log has no checkpoint). The activity records use the Email Activity CSV column names;
every value is invented (.example domains, RFC 5737 addresses).
"""

import contextlib
import hashlib
import io
import json
import tarfile
import time
from pathlib import Path

import pytest

from valkyrie_ir import audit, cli
from valkyrie_ir.cli import main
from valkyrie_ir.hashing import canonical_json, sha256_text

T0 = 1791244800   # 2026-10-06T00:00:00Z
WINDOW = ["--filter", "all", "--requested-start", "2026-10-06T00:00:00Z", "--requested-end", "2026-10-06T01:00:00Z"]
HEADER = "processed,message_id,event,api_key_id,email,originating_ip,subject,from\n"
RELEASED = Path(__file__).parent / "fixtures" / "sendgrid" / "released" / "case-0.2.0.dev1-master-2d07276.tar.gz"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = main([str(a) for a in argv])
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def _log(root: Path) -> Path:
    return root / "logs" / "valkyrie-audit.jsonl"


def _lines(root: Path) -> list[dict]:
    return [json.loads(x) for x in _log(root).read_text(encoding="utf-8").splitlines() if x.strip()]


def _write_lines(root: Path, entries: list[dict], rehash_from: int = 0) -> None:
    """Write ``entries`` back, with the hash chain computed again from entry index ``rehash_from`` on (an edit made
    by someone who knows how the chain is computed)."""
    prev = entries[rehash_from - 1]["hash"] if rehash_from else audit.GENESIS
    for e in entries[rehash_from:]:
        e["prev_hash"] = prev
        e["hash"] = sha256_text(prev + canonical_json({k: v for k, v in e.items() if k != "hash"}))
        prev = e["hash"]
    _log(root).write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries), encoding="utf-8")


def _csv(root: Path, name: str, i: int) -> Path:
    p = root / "evidence" / name
    p.write_text(HEADER + f"{T0 + i},m{i:04d}.f.1.0,processed,KeyAbc123,u{i}@harbor.example,192.0.2.10,Hi,"
                          f"s@sender.example\n", encoding="utf-8")
    return p


def _case(tmp_path: Path) -> Path:
    root = tmp_path / "case"
    assert run("case", "init", root)[0] == 0
    assert run("intake", root, _csv(root, "a.csv", 1), "--source", "sendgrid-activity-csv", *WINDOW)[0] in (0, 1)
    return root


def _no_full_read(monkeypatch):
    def refuse(*_a, **_kw):
        raise AssertionError("the whole audit log was read")
    monkeypatch.setattr(audit, "_read_lines", refuse)


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def test_every_entry_records_the_manifest_as_the_log_records_it(tmp_path):
    root = _case(tmp_path)
    rid = None
    con = __import__("duckdb").connect(str(root / "analysis/valkyrie/evidence.duckdb"), read_only=True)
    try:
        rid = con.execute("SELECT record_id FROM sg_event").fetchone()[0]
    finally:
        con.close()
    for argv in (("sendgrid", "report", root), ("show", root, rid[:16]),
                 ("evidence", "annotate", root, 1, "--note", "n"), ("sendgrid", "report", root, "--shareable")):
        assert run(*argv)[0] in (0, 1), argv
    sha, at = None, None
    for e in _lines(root):
        for o in e["outputs"]:
            if o["path"] == "case.json":
                sha, at = o["sha256"], e["seq"]
        assert e["checkpoint"] == {"manifest_sha256": sha, "seq": at}
        assert "checkpoint" not in e["result"]
    assert sha == _sha(root / "case.json")
    assert audit.checkpoint_problems(_log(root)) == []
    assert run("verify", root)[0] == 0


def test_a_command_that_changes_the_case_reads_only_the_last_entry(tmp_path, monkeypatch):
    root = _case(tmp_path)
    for i in range(300):
        audit.append(_log(root), "show", ["show", str(root), f"{i:08x}"], result={"record_id": f"{i:064x}"})
    _no_full_read(monkeypatch)
    case = cli._open_for_write(root)
    cli._release_all()
    assert case.root == root.resolve()
    assert audit.head(_log(root))[0] == 302
    assert run("evidence", "annotate", root, 1, "--note", "read from the end")[0] == 0
    monkeypatch.undo()
    assert _lines(root)[-1]["checkpoint"]["seq"] == 303 and run("verify", root)[0] == 0


def test_a_log_without_checkpoints_is_read_through_and_the_next_entry_carries_one(tmp_path, monkeypatch):
    with tarfile.open(RELEASED) as tar:
        tar.extractall(tmp_path, filter="data")
    root = tmp_path / "case"
    entries = _lines(root)
    assert entries and not any("checkpoint" in e for e in entries)   # as 0.2.0.dev1 wrote it
    reads = {"n": 0}
    real = audit.entries

    def counting(*a, **kw):
        reads["n"] += 1
        return real(*a, **kw)
    monkeypatch.setattr(audit, "entries", counting)
    cli._open_for_write(root)
    cli._release_all()
    assert reads["n"] == 1   # the full read of a legacy log
    rc, _out, err = run("evidence", "annotate", root, 1, "--note", "after the released version")
    assert rc == 0, err
    last = _lines(root)[-1]
    recorded = [(o["sha256"], e["seq"]) for e in _lines(root) for o in e["outputs"] if o["path"] == "case.json"]
    assert last["checkpoint"] == {"manifest_sha256": recorded[-1][0], "seq": recorded[-1][1]}
    assert last["checkpoint"]["manifest_sha256"] == _sha(root / "case.json")
    monkeypatch.undo()
    _no_full_read(monkeypatch)
    cli._open_for_write(root)   # now from the last entry
    cli._release_all()
    monkeypatch.undo()
    assert run("verify", root)[0] == 0


def test_a_legacy_entry_after_checkpoints_is_read_through(tmp_path):
    # an earlier version appended to a log this version wrote: its entry has no checkpoint, and case.json changed
    root = _case(tmp_path)
    entries = _lines(root)
    case_json = root / "case.json"
    data = json.loads(case_json.read_text(encoding="utf-8"))
    data["evidence"][0]["note"] = "annotated by an earlier version"
    case_json.write_text(json.dumps(data, indent=2), encoding="utf-8")
    legacy = {k: v for k, v in entries[-1].items() if k != "checkpoint"}
    legacy.update(seq=len(entries) + 1, command="evidence annotate", inputs=[], result={},
                  outputs=[{"path": "case.json", "sha256": _sha(case_json)}])
    _write_lines(root, entries + [legacy], rehash_from=len(entries))
    cli._open_for_write(root)
    cli._release_all()
    assert run("sendgrid", "report", root)[0] in (0, 1)
    assert _lines(root)[-1]["checkpoint"] == {"manifest_sha256": _sha(case_json), "seq": len(entries) + 1}
    assert run("verify", root)[0] == 0


def test_a_cut_last_line_stops_a_command_before_it_changes_anything(tmp_path):
    root = _case(tmp_path)
    good = _log(root).read_bytes()
    for cut in (good[:-1], good + good[:60]):
        _log(root).write_bytes(cut)
        before = (root / "case.json").read_bytes()
        rc, _out, err = run("evidence", "annotate", root, 1, "--note", "x")
        assert rc == 3 and "does not end with a line break" in err
        assert (root / "case.json").read_bytes() == before and _log(root).read_bytes() == cut
    _log(root).write_bytes(good)
    assert run("verify", root)[0] == 0


def test_a_checkpoint_that_disagrees_with_the_manifest_is_caught_not_trusted(tmp_path):
    root = _case(tmp_path)
    good_log, good_manifest = _log(root).read_bytes(), (root / "case.json").read_bytes()
    # case.json changed outside valkyrie-ir: the checkpoint and the log agree, case.json does not
    data = json.loads(good_manifest)
    data["evidence"][0]["filter"] = "edited"
    (root / "case.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    rc, _out, err = run("evidence", "annotate", root, 1, "--note", "x")
    assert rc == 3 and "changed outside valkyrie-ir since the last command recorded it" in err
    (root / "case.json").write_bytes(good_manifest)
    # the checkpoint of an entry that records no case.json names another one than the log records (the chain
    # computed again): refused, nothing changed
    assert run("sendgrid", "report", root)[0] in (0, 1)
    good_log = _log(root).read_bytes()
    entries = _lines(root)
    entries[-1]["checkpoint"] = {"manifest_sha256": "0" * 64, "seq": 1}
    _write_lines(root, entries, rehash_from=len(entries) - 1)
    before = _log(root).read_bytes()
    rc, _out, err = run("evidence", "annotate", root, 1, "--note", "x")
    assert rc == 3 and "names case.json " + "0" * 64 + " as recorded, but the log records" in err
    assert _log(root).read_bytes() == before and (root / "case.json").read_bytes() == good_manifest
    rc, out, _err = run("verify", root)
    assert rc == 1 and "PROBLEM: audit log: line 3: the checkpoint names case.json " + "0" * 64 in out
    # a checkpoint that contradicts its own entry is not one this version writes: the log is read through
    entries = entries[:-1]
    entries[-1]["checkpoint"] = {"manifest_sha256": _sha(root / "case.json"), "seq": 1}
    _write_lines(root, entries, rehash_from=len(entries) - 1)
    assert audit.checkpoint(entries[-1]) is None
    rc, out, _err = run("verify", root)
    assert "PROBLEM: audit log: line 2: the checkpoint is not one valkyrie-ir writes" in out
    assert run("evidence", "annotate", root, 1, "--note", "x")[0] == 0   # read through: the log records case.json
    _log(root).write_bytes(good_log)


def test_verify_checks_every_checkpoint_against_the_entries_before_it(tmp_path):
    root = _case(tmp_path)
    assert run("evidence", "annotate", root, 1, "--note", "n")[0] == 0
    assert run("sendgrid", "report", root)[0] in (0, 1)
    entries = _lines(root)
    first = entries[0]["outputs"][0]["sha256"]
    entries[-1]["checkpoint"] = {"manifest_sha256": first, "seq": 1}   # the case.json of case init
    _write_lines(root, entries, rehash_from=len(entries) - 1)
    ok, n, _chain = audit.verify(_log(root))
    assert ok and n == 4   # the chain is intact: the checkpoint check finds it
    rc, out, _err = run("verify", root)
    assert rc == 1
    assert (f"PROBLEM: audit log: line 4: the checkpoint names case.json {first} recorded by entry 1, but the log "
            f"records {entries[2]['outputs'][0]['sha256']} (entry 3)") in out


@pytest.mark.parametrize("n", [20_000])
def test_a_large_log_opens_for_writing_from_its_last_entry(tmp_path, monkeypatch, n):
    root = _case(tmp_path)
    monkeypatch.setattr(audit.os, "fsync", lambda fd: None)
    case = cli._open_for_write(root)
    try:
        for i in range(n - 2):
            cli._audit(case, "show", ["show", str(root), "abcdef12"], result={"record_id": f"{i:064x}"})
    finally:
        cli._release_all()
    monkeypatch.undo()
    _no_full_read(monkeypatch)
    t = time.monotonic()
    cli._open_for_write(root)
    took = time.monotonic() - t
    cli._release_all()
    assert took < 5, took
    assert audit.head(_log(root))[0] == n


def test_the_audit_head_is_read_from_the_end(tmp_path, monkeypatch):
    root = _case(tmp_path)
    last = _lines(root)[-1]
    _no_full_read(monkeypatch)
    assert audit.head(_log(root)) == (last["seq"], last["hash"])
    assert audit.head(tmp_path / "none.jsonl") == (0, audit.GENESIS)


def test_an_append_without_a_case_writes_a_checkpoint_of_nothing_recorded(tmp_path):
    log = tmp_path / "logs" / "valkyrie-audit.jsonl"
    e = audit.append(log, "show", ["show"])
    assert e["checkpoint"] == {"manifest_sha256": None, "seq": None} and audit.checkpoint(e) == (None, None)
    e = audit.append(log, "x", [], outputs=[{"path": "case.json", "sha256": "a" * 64}])
    assert e["checkpoint"] == {"manifest_sha256": "a" * 64, "seq": 2}
    assert audit.append(log, "y", [])["checkpoint"] == {"manifest_sha256": "a" * 64, "seq": 2}
    assert audit.checkpoint_problems(log) == [] and audit.verify(log) == (True, 3, [])


@pytest.mark.parametrize("drop", ["prev_hash", "command"])
def test_a_last_line_with_the_current_checkpoint_that_is_not_an_entry_stops_a_command(tmp_path, drop):
    """The fast path checks the last line as the full scan checks every line: a line with a 'seq', a 'hash' and the
    current checkpoint, but without the rest of an entry, stops the command with the full scan's reason."""
    root = _case(tmp_path)
    last = _lines(root)[-1]
    forged = {"seq": last["seq"] + 1, "hash": "x", "checkpoint": last["checkpoint"]}
    if drop == "command":
        forged["prev_hash"] = last["hash"]
    with _log(root).open("a", encoding="utf-8") as f:
        f.write(json.dumps(forged, sort_keys=True) + "\n")
    lineno = len(_log(root).read_text(encoding="utf-8").splitlines())
    case_json, log = (root / "case.json").read_bytes(), _log(root).read_bytes()
    for argv in (("sendgrid", "report", root), ("evidence", "annotate", root, 1, "--note", "n"),
                 ("intake", root, _csv(root, "b.csv", 2), "--source", "sendgrid-activity-csv", *WINDOW)):
        rc, _out, err = run(*argv)
        assert rc == 3, (argv, err)
        assert f"line {lineno} is not an audit entry (it has no '{drop}' string)" in err, err
        assert "is not a valid entry" in err
        assert (root / "case.json").read_bytes() == case_json and _log(root).read_bytes() == log
    assert not list((root / "reports").iterdir())
    with pytest.raises(audit.AuditError, match=f"line {lineno} is not an audit entry"):
        audit.append(_log(root), "show", ["show"])
    rc, out, _err = run("verify", root)
    assert rc == 1 and f"line {lineno}: not an audit entry (it has no '{drop}' string)" in out, out
