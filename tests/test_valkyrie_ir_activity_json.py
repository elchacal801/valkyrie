"""Activity exports in JSON (``--source sendgrid-activity-json``), read through the column map into sg_event.

Fixtures: synthetic, built in the tests. The record keys follow the column names of SendGrid's support article on
the Email Activity CSV export (processed, message_id, event, api_key_id, email, originating_ip, subject, from, ...)
and the Email Logs and Event Webhook spellings in schema.ALIASES; the values are invented (.example domains, RFC 5737
addresses). No SendGrid document describes the JSON layout of a support export, so these are schema-derived, not
captures.
"""

import csv
import gzip
import json
import zipfile
from pathlib import Path

import duckdb
import pytest

from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import activity_json

OK = (0, 1)
T0 = 1791244800   # 2026-10-06T00:00:00Z
WINDOW = ["--filter", "all", "--requested-start", "2026-10-06T00:00:00Z", "--requested-end", "2026-10-06T01:00:00Z"]


def rec(i: int, **kw) -> dict:
    r = {"processed": T0 + i, "message_id": f"m{i:04d}.filter0001.1.0", "event": "processed", "api_key_id": "KeyAbc123",
         "email": f"user{i}@harbor.example", "originating_ip": "192.0.2.10", "subject": "Your order",
         "from": "shop@sender.example"}
    r.update(kw)
    return r


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _w(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    path.chmod(0o444)
    return path


def _intake(root, path, *opts) -> int:
    return main(["intake", str(root), str(path), "--source", "sendgrid-activity-json", *opts])


def _entries(root) -> list[dict]:
    return json.loads((root / "case.json").read_text())["evidence"]


def _rows(root, sql, params=None):
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        return con.execute(sql, params or []).fetchall()
    finally:
        con.close()


def _jsonl(recs) -> str:
    return "\n".join(json.dumps(r) for r in recs) + "\n"


@pytest.mark.parametrize("shape,data,expected", [
    ("array", json.dumps([rec(1), rec(2), rec(3)]), "a JSON array of records"),
    ("pretty array", json.dumps([rec(1), rec(2), rec(3)], indent=2), "a JSON array of records"),
    ("json lines", _jsonl([rec(1), rec(2), rec(3)]), "JSON Lines, or records one after the other"),
    ("concatenated", "\n".join(json.dumps(r, indent=2) for r in [rec(1), rec(2), rec(3)]),
     "JSON Lines, or records one after the other"),
    ("wrapper", json.dumps({"records": [rec(1), rec(2), rec(3)]}), "an object holding the array of records"),
])
def test_every_shape_is_read_into_the_activity_records(tmp_path, shape, data, expected):
    root = _case(tmp_path)
    f = _w(root / "evidence" / "export.json", data)
    assert _intake(root, f, *WINDOW) == 0
    e = _entries(root)[0]
    assert e["json_shape"] == expected and e["records_parsed"] == 3 and e["records_rejected"] == 0
    assert e["column_map"]["ts"] == "processed" and e["column_map"]["from_addr"] == "from"
    rows = _rows(root, "SELECT ordinal, event, email, api_key_id, ts_utc, message_id, msg_root FROM sg_event "
                       "ORDER BY ordinal")
    assert [r[0] for r in rows] == [1, 2, 3]
    assert rows[0][1:4] == ("processed", "user1@harbor.example", "KeyAbc123")
    assert str(rows[0][4]) == "2026-10-06 00:00:01" and rows[0][6] == "m0001"
    if shape == "wrapper":
        assert e["records_key"] == "records"
    assert main(["verify", str(root)]) == 0
    assert main(["sendgrid", "report", str(root)]) in OK


def test_values_as_the_column_map_reads_them(tmp_path):
    root = _case(tmp_path)
    recs = [rec(1, event=" Delivered ", email=" Jo@Harbor.Example ", api_key_id=" K1 ", asm_group_id=42,
                categories=["promo", "fall"], meta={"campaign": "c1"}, attempt=None, mx=""),
            rec(2, categories="single", processed=str(T0 + 2), extra_flag=True)]
    f = _w(root / "evidence" / "export.jsonl", _jsonl(recs))
    assert _intake(root, f, *WINDOW) == 0
    e = _entries(root)[0]
    assert e["column_notes"]["meta"].startswith("not mapped (its values are objects or arrays")
    assert e["column_map"]["category"] == "categories" and "meta" not in e["column_map"].values()
    assert e["header"] == ["processed", "message_id", "event", "api_key_id", "email", "originating_ip", "subject",
                           "from", "asm_group_id", "categories", "meta", "attempt", "mx", "extra_flag"]
    r = _rows(root, "SELECT event, email, api_key_id, asm_group_id, category, attempt, mx, ts_raw, raw FROM sg_event "
                    "ORDER BY ordinal")
    assert r[0][:7] == ("delivered", "jo@harbor.example", "K1", "42", '["promo","fall"]', None, "")
    assert r[1][4] == '["single"]' and r[1][7] == str(T0 + 2)   # one category as the array every source writes
    raw = json.loads(r[0][8])
    assert raw["meta"] == {"campaign": "c1"} and list(raw) == sorted(raw)


def test_records_key_and_map(tmp_path, capsys):
    root = _case(tmp_path)
    body = {"count": 2, "next": None, "items": [{"when": T0 + 1, "kind": "processed", "rcpt": "a@harbor.example",
                                                  "msg": "m1.x"},
                                                 {"when": T0 + 2, "kind": "delivered", "rcpt": "a@harbor.example",
                                                  "msg": "m1.x"}]}
    f = _w(root / "evidence" / "wrapped.json", json.dumps(body))
    assert _intake(root, f, *WINDOW) == 3          # several keys, one of them an array of objects: which is it?
    err = capsys.readouterr().err
    assert "--records-key KEY" in err and "items" in err and _entries(root) == []
    assert _intake(root, f, "--records-key", "nope", *WINDOW) == 3
    assert "has no key 'nope'" in capsys.readouterr().err
    assert _intake(root, f, "--records-key", "items", *WINDOW) == 3
    assert "no timestamp key found" in capsys.readouterr().err and _entries(root) == []
    assert _intake(root, f, "--records-key", "items", "--map", "when=ts", "--map", "kind=event", "--map",
                   "rcpt=email", "--map", "msg=message_id", *WINDOW) == 1    # no originating_ip or api_key_id
    e = _entries(root)[0]
    assert e["records_key"] == "items" and e["records_parsed"] == 2
    assert e["column_map"] == {"ts": "when", "event": "kind", "email": "rcpt", "message_id": "msg"}
    assert _rows(root, "SELECT event, email, msg_root FROM sg_event ORDER BY ordinal") == \
        [("processed", "a@harbor.example", "m1"), ("delivered", "a@harbor.example", "m1")]
    assert main(["verify", str(root)]) == 0
    # --map naming a key no record has is refused, and nothing is stored
    root2 = _case(tmp_path / "second")
    g = _w(root2 / "evidence" / "export.json", json.dumps([rec(1)]))
    assert _intake(root2, g, "--map", "missing=subject", *WINDOW) == 3
    assert "--map names keys that no record has" in capsys.readouterr().err and _entries(root2) == []


def test_options_that_belong_to_other_source_types_are_refused(tmp_path, capsys):
    root = _case(tmp_path)
    f = _w(root / "evidence" / "export.json", json.dumps([rec(1)]))
    for opt in (["--delimiter", ";"], ["--accept-unaccounted-lines"], ["--aggregated-by", "day"]):
        assert _intake(root, f, *opt, *WINDOW) == 3
        assert "not apply to --source sendgrid-activity-json" in capsys.readouterr().err
    assert _entries(root) == []
    c = _w(root / "evidence" / "a.csv", "processed,event,email\n1791244801,processed,a@harbor.example\n")
    assert main(["intake", str(root), str(c), "--source", "sendgrid-activity-csv", "--records-key", "x", *WINDOW]) == 3
    assert "--records-key does not apply to --source sendgrid-activity-csv" in capsys.readouterr().err


def test_gzip_and_encodings(tmp_path, capsys):
    root = _case(tmp_path)
    recs = [rec(1, subject="Façade €5"), rec(2)]
    gz = root / "evidence" / "export.jsonl.gz"
    gz.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(gz, "wb") as fh:
        fh.write(_jsonl(recs).encode())
    gz.chmod(0o444)
    assert _intake(root, gz, *WINDOW) == 0
    cp = _w(root / "evidence" / "cp1252.json", json.dumps(recs, ensure_ascii=False).encode("cp1252"))
    assert _intake(root, cp, *WINDOW) == 3
    assert "is not UTF-8" in capsys.readouterr().err
    u16 = _w(root / "evidence" / "utf16.json",
             json.dumps([rec(3, subject="Façade €5")], ensure_ascii=False).encode("utf-16"))
    assert _intake(root, u16, *WINDOW) == 3
    assert "--encoding utf-16" in capsys.readouterr().err
    assert _intake(root, cp, "--encoding", "cp1252", *WINDOW) in OK    # the same records again: duplicates
    assert _intake(root, u16, "--encoding", "utf-16", *WINDOW) == 0
    assert [r[0] for r in _rows(root, "SELECT DISTINCT subject FROM sg_event WHERE ordinal = 1 ORDER BY 1")] == \
        ["Façade €5"]
    assert main(["verify", str(root)]) == 0


def test_a_zip_of_json_exports_and_other_members(tmp_path, capsys):
    root = _case(tmp_path)
    z = root / "evidence" / "bulk.zip"
    z.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("part1.json", json.dumps([rec(1), rec(2)]))
        zf.writestr("part2.jsonl", " " * 5000 + "\n" + _jsonl([rec(3)]))   # JSON after more than 4,096 blanks
        zf.writestr("README.txt", "Exported for the ticket.\n")
        zf.writestr("blank.json", " \n\t ")
    z.chmod(0o444)
    assert _intake(root, z, *WINDOW) == 1
    roles = [(e["role"], e.get("reason")) for e in _entries(root)]
    assert [r for r, _ in roles] == ["container", "parsed", "parsed", "member-not-parsed", "member-not-parsed"]
    assert roles[3][1] == "content does not look like JSON for --source sendgrid-activity-json"
    assert roles[4][1] == "the member holds only white space"
    assert _rows(root, "SELECT count(*) FROM sg_event")[0][0] == 3
    assert main(["verify", str(root)]) == 0
    assert any(r == "member-not-parsed" for r, _ in roles)


def test_a_record_in_both_a_csv_and_a_json_export_is_counted_once(tmp_path):
    root = _case(tmp_path)
    recs = [rec(1), rec(2), rec(3, event="delivered")]
    p = root / "evidence" / "act.csv"
    with open(p, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(list(recs[0]))
        for r in recs[:2]:
            w.writerow([r[k] for k in recs[0]])
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", *WINDOW]) in OK
    f = _w(root / "evidence" / "support.jsonl", _jsonl(recs))
    assert _intake(root, f, *WINDOW) == 0
    assert main(["sendgrid", "report", str(root)]) in OK
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    assert js["summary"]["totals"]["records"] == 3
    assert js["cross_file"]["exact_duplicates_removed"][0]["records"] == 2


def test_inspect_lists_keys_and_never_values(tmp_path, capsys):
    f = _w(tmp_path / "export.jsonl", _jsonl([rec(1, secret_marker="VALUE-NOT-SHOWN-9"), rec(2)]))
    assert main(["sendgrid", "inspect", str(f)]) == 0
    out = capsys.readouterr().out
    assert "'processed'" in out and "mapped to ts" in out and "VALUE-NOT-SHOWN-9" not in out
    assert "user1@harbor.example" not in out
    g = _w(tmp_path / "nots.json", json.dumps([{"when": T0, "event": "processed"}]))
    assert main(["sendgrid", "inspect", str(g)]) == 1
    assert "--map KEY=ts" in capsys.readouterr().out


def test_verify_detects_a_changed_field(tmp_path, capsys):
    root = _case(tmp_path)
    f = _w(root / "evidence" / "export.json", json.dumps([rec(1), rec(2)]))
    assert _intake(root, f, *WINDOW) == 0
    assert main(["verify", str(root)]) == 0
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"))
    con.execute("UPDATE sg_event SET email = 'other@harbor.example' WHERE ordinal = 2")
    con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    assert "email IS DISTINCT FROM" in capsys.readouterr().out


# ----- broken lines, several records on a line, categories, messages ---------------------------------------------

def test_a_cut_line_followed_by_more_than_the_value_limit_is_one_rejected_record(tmp_path, monkeypatch):
    """JSON Lines are read one line at a time, so a cut line is rejected however much of the file follows it (the
    limit is lowered here to stand for 64 MB)."""
    monkeypatch.setattr(activity_json, "MAX_VALUE_BYTES", 2000)
    root = _case(tmp_path)
    good = [json.dumps(rec(i)) for i in range(1, 40)]
    cut = json.dumps(rec(99))[:60]   # ends inside a string
    lines = good[:3] + [cut] + good[3:]
    assert sum(len(x) + 1 for x in good[3:]) > 4 * 2000
    f = _w(root / "evidence" / "big.jsonl", "\n".join(lines) + "\n")
    assert _intake(root, f, *WINDOW) == 1
    e = _entries(root)[0]
    assert e["records_parsed"] == 39 and e["records_rejected"] == 1
    assert _rows(root, "SELECT line, error_type FROM sg_reject") == [(4, "INVALID JSON")]
    assert main(["verify", str(root)]) == 0


def test_a_broken_first_line_of_json_lines_is_refused_as_such(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(activity_json, "MAX_VALUE_BYTES", 2000)
    root = _case(tmp_path)
    lines = [json.dumps(rec(99))[:60]] + [json.dumps(rec(i)) for i in range(1, 40)]
    f = _w(root / "evidence" / "big.jsonl", "\n".join(lines) + "\n")
    assert _intake(root, f, *WINDOW) == 3
    assert "line 1 is not valid JSON" in capsys.readouterr().err
    assert _entries(root) == []


def test_several_rejected_records_on_one_line_are_each_counted(tmp_path, capsys):
    root = _case(tmp_path)
    data = (json.dumps(rec(1), indent=2) + "\n"
            + json.dumps({"event": "open"}) + " " + json.dumps([1]) + " " + json.dumps({"event": "click"}) + "\n"
            + json.dumps(rec(2), indent=2) + "\n")
    f = _w(root / "evidence" / "export.json", data)
    assert _intake(root, f, *WINDOW) == 1
    e = _entries(root)[0]
    assert e["records_parsed"] == 2 and e["records_rejected"] == 3
    assert _rows(root, "SELECT line, error_type FROM sg_reject ORDER BY error_type") == \
        [(11, "MISSING TIMESTAMP"), (11, "MISSING TIMESTAMP"), (11, "NOT AN OBJECT")]
    assert "3 record(s) could not be parsed" in capsys.readouterr().err
    assert main(["verify", str(root)]) == 0
    assert main(["sendgrid", "report", str(root)]) in OK
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    assert js["coverage"][0]["records_rejected"] == 3
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    assert "3 records: some lines hold more than one" in md


def test_messages_about_rejects_in_an_array_name_record_numbers(tmp_path, capsys):
    root = _case(tmp_path)
    f = _w(root / "evidence" / "export.json", json.dumps([rec(1), "text", rec(2)]))
    assert _intake(root, f, *WINDOW) == 1
    err = capsys.readouterr().err
    assert "listed in the report by record numbers in the array" in err and "physical line" not in err
    assert main(["sendgrid", "report", str(root)]) in OK
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    assert "their record numbers are listed in §3" in md and "their line numbers" not in md



def test_a_csv_copy_and_a_json_export_copy_with_one_category_are_one_event(tmp_path):
    """A category is stored as the text of a JSON array whatever the export writes: a CSV cell 'promo', a JSON
    string and a one-element JSON array are the same category, so copies of one event match."""
    root = _case(tmp_path)
    events = [rec(i, category="promo" if i <= 5 else ["promo", "fall"]) for i in range(1, 11)]
    f = _w(root / "evidence" / "support.jsonl", _jsonl(events))
    assert _intake(root, f, *WINDOW) == 0
    p = root / "evidence" / "act.csv"
    with open(p, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(list(events[0]))
        for r in events:
            w.writerow([json.dumps(r[k], separators=(",", ":")) if isinstance(r[k], list) else r[k]
                        for k in events[0]])
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", *WINDOW]) in OK
    assert main(["sendgrid", "report", str(root)]) in OK
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    assert js["summary"]["totals"]["records"] == 10
    assert js["cross_file"]["exact_duplicates_removed"][0]["records"] == 10
    assert sorted(set(r[0] for r in _rows(root, "SELECT category FROM sg_event"))) == \
        ['["promo","fall"]', '["promo"]']
