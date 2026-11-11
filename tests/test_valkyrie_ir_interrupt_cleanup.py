"""An interrupted intake leaves no temporary working copy in analysis/valkyrie/work, also when the reader that made
the copy did not get to remove it.

Fixtures: schema-derived, not captures. The activity records use the Email Activity column names; every value is
invented (.example domains, RFC 5737 addresses). The readers are replaced here by stand-ins that leave a working file
behind and raise Interrupted, as a reader does whose finally clause did not run.
"""

import contextlib
import io
import json
from pathlib import Path

import pytest

from valkyrie_ir import cli
from valkyrie_ir.case import Interrupted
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


def _case(tmp_path: Path) -> Path:
    root = tmp_path / "case"
    assert run("case", "init", root)[0] == 0
    return root


def _leave_a_file_and_interrupt(name: str):
    def stand_in(*args, **_kw):
        opts = next(a for a in args if isinstance(a, dict) and "_work_dir" in a)
        work = Path(opts["_work_dir"])
        work.mkdir(parents=True, exist_ok=True)
        (work / name).write_text("staged\n", encoding="utf-8")
        raise Interrupted(2)
    return stand_in


@pytest.mark.parametrize("source", ["sendgrid-activity-json", "sendgrid-activity-csv"])
def test_an_interrupted_intake_removes_the_working_files_its_reader_left(tmp_path, monkeypatch, source):
    root = _case(tmp_path)
    if source == "sendgrid-activity-json":
        p = root / "evidence" / "a.jsonl"
        p.write_text(json.dumps({"processed": T0, "event": "processed", "email": "u@harbor.example"}) + "\n",
                     encoding="utf-8")
        monkeypatch.setattr(activity_json, "ingest", _leave_a_file_and_interrupt("activity-json-1.csv"))
    else:
        p = root / "evidence" / "a.csv"
        p.write_text(HEADER + f"{T0},m1.f.1.0,processed,K,u@harbor.example,192.0.2.10,Hi,s@sender.example\n",
                     encoding="utf-8")

        def csv_stand_in(con, path, comp, eid, sha, lines, opts, label):
            return _leave_a_file_and_interrupt("transcoded-1.csv")(opts)
        monkeypatch.setattr(ingest, "_ingest_activity_csv", csv_stand_in)
    rc, _out, err = run("intake", root, p, "--source", source, *WINDOW)
    assert rc == cli.EXIT_INTERRUPTED, err
    assert err.strip().splitlines()[-1] == "interrupted"
    work = root / "analysis/valkyrie/work"
    assert not work.exists() or not any(work.iterdir())
    assert json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"] == []
    monkeypatch.undo()
    rc, out, _err = run("verify", root)
    assert rc == 0, out
