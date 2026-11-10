"""Tests of medium and low findings of the second review of the v0.2.0 work that had no test of their own: column
names that look like a JSON path, the hint for a JSON member of a zip, a record larger than the default staging
line, white space in an Email Logs file, and the length of an Email Logs search query.

Fixtures: synthetic, built in the tests. Activity rows use column names of SendGrid's support article on the Email
Activity CSV export; the Email Logs responses come from tests/sg_emaillogs_fixtures.py (tsg_logs_v3.json). Every value
is invented: .example domains, RFC 5737 addresses.
"""

import json
import time
import zipfile
from pathlib import Path

import duckdb

from tests import sg_emaillogs_fixtures as F
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid.emaillogs import query

OK = (0, 1)
T0 = F.T0
WINDOW = ["--filter", "all", "--requested-start", F.iso(T0), "--requested-end", F.iso(T0 + 3600)]


def _case(tmp_path: Path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    (root / "evidence").mkdir(exist_ok=True)
    return root


def _entries(root: Path) -> list[dict]:
    return json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]


def _rows(root: Path, sql: str) -> list[tuple]:
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


def test_columns_named_like_a_json_path_are_read_and_verified_by_their_name(tmp_path):
    """A CSV column named '$msg' or '/ev' is a key of the stored row, not a path into it: intake reads the cell and
    verify derives the same value from the stored row."""
    root = _case(tmp_path)
    p = root / "evidence" / "a.csv"
    p.write_text(f"processed,$msg,/ev,email,$.event\n{T0},m1.f.1.0,processed,a@harbor.example,decoy\n", encoding="utf-8")
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--map", "$msg=message_id",
                 "--map", "/ev=event", *WINDOW]) in OK
    assert _rows(root, "SELECT message_id, event, email FROM sg_event") == [("m1.f.1.0", "processed",
                                                                            "a@harbor.example")]
    assert main(["verify", str(root)]) == 0


def test_a_json_member_of_a_zip_is_named_as_a_possible_activity_export_in_json(tmp_path):
    root = _case(tmp_path)
    z = root / "evidence" / "bundle.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("export.json", json.dumps([{"processed": T0, "event": "processed", "email": "a@harbor.example",
                                                "message_id": "m1"}]))
    z.chmod(0o444)
    assert main(["intake", str(root), str(z), "--source", "sendgrid-activity-csv", *WINDOW]) == 1
    reason = next(e["reason"] for e in _entries(root) if e["role"] == "member-not-parsed")
    assert "if it is an activity export in JSON, intake the zip again with --source sendgrid-activity-json" in reason
    assert "if it is Stats API output, intake the zip again with --source sendgrid-stats-json" in reason


def test_a_record_larger_than_the_default_staging_line_is_stored(tmp_path):
    """A record of 3 MiB of text that takes two bytes per character (6 MiB when stored) is read, stored and verified:
    the staging line limit follows the longest stored record."""
    root = _case(tmp_path)
    big = "é" * (3 * 1024 * 1024)
    recs = [{"processed": T0, "event": "processed", "email": "a@harbor.example", "message_id": "m1", "subject": big},
            {"processed": T0 + 1, "event": "processed", "email": "b@harbor.example", "message_id": "m2"}]
    p = root / "evidence" / "big.jsonl"
    p.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in recs), encoding="utf-8")
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-json", *WINDOW]) in OK
    assert _entries(root)[0]["records_parsed"] == 2 and _entries(root)[0]["records_rejected"] == 0
    assert _rows(root, "SELECT message_id, length(subject) FROM sg_event ORDER BY ordinal") == \
        [("m1", len(big)), ("m2", None)]
    assert main(["verify", str(root)]) == 0


def test_white_space_of_any_length_in_an_email_logs_file_is_passed(tmp_path):
    """4 MiB of white space before the response, after the '[' of its message list and after its last value."""
    root = _case(tmp_path)
    ev = root / "evidence"
    pad = " " * (4 * 1024 * 1024)
    text = json.dumps(F.search_response([F.search_message(F.sg_message_id(0, 0), "a@harbor.example", T0 + 1.25)]))
    assert '"messages": [' in text
    (ev / "s.json").write_text(pad + text.replace('"messages": [', '"messages": [' + pad) + "\n" + pad, encoding="utf-8")
    (ev / "s.request.json").write_text(json.dumps(F.search_body(T0, T0 + 900)) + "\n", encoding="utf-8")
    (ev / "s.headers.txt").write_text(F.header_block(date=T0 + 3600), encoding="utf-8")
    for f in ev.glob("s.*"):
        f.chmod(0o444)
    started = time.monotonic()
    assert main(["intake", str(root), str(ev / "s.json"), "--source", "sendgrid-email-logs"]) in OK
    assert time.monotonic() - started < 60      # a step per character squared would take hours
    assert _rows(root, "SELECT count(*) FROM sg_logs_message WHERE kind = 'search'") == [(1,)]
    assert main(["verify", str(root)]) == 0


def test_a_long_search_query_is_read_in_time_that_grows_with_its_length():
    """A query of 1.7 million characters (100,000 conditions) is read at once; a tokenizer that searched from the
    start of the text for each token would take minutes."""
    window = F.search_body(T0, T0 + 900)["query"]
    assert query.read_query(window)["state"] == query.READ
    q = window + " AND subject = 'x'" * 100_000
    started = time.monotonic()
    out = query.read_query(q)
    assert time.monotonic() - started < 30
    assert out["state"] == query.READ and out["other"] == 100_000 and out["lo"] is not None
