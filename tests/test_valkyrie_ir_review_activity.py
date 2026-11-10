"""Regression tests for the review of activity exports in JSON (``--source sendgrid-activity-json``): files larger
than one value may be, objects that hold the records, records that cannot be stored, keys that name one field in
different records, key names from the evidence, and what 'sendgrid inspect' says.

Fixtures: synthetic, built in the tests, as in tests/test_valkyrie_ir_activity_json.py: record keys follow the
column names of SendGrid's support article on the Email Activity CSV export and the spellings in schema.ALIASES;
values are invented (.example domains, RFC 5737 addresses). No SendGrid document describes the JSON layout of a
support export, so these are schema-derived, not captures.
"""

import json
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
    return {k: v for k, v in r.items() if v is not ...}


def _case(tmp_path, name="case") -> Path:
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    return root


def _w(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    path.chmod(0o444)
    return path


def _intake(root, path, *opts) -> int:
    return main(["intake", str(root), str(path), "--source", "sendgrid-activity-json", *opts, *WINDOW])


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


# ----- an object that holds the records ------------------------------------------------------------------------

def test_an_object_holding_the_records_is_read_whatever_its_size_and_layout(tmp_path, monkeypatch):
    """One record per line inside {"data": [...]}, the whole far larger than one value may be (the limit is lowered
    here to stand for 64 MB): read element by element, not refused as JSON Lines with a bad first line."""
    monkeypatch.setattr(activity_json, "MAX_VALUE_BYTES", 2000)
    root = _case(tmp_path)
    body = '{"data": [\n' + ",\n".join(json.dumps(rec(i)) for i in range(1, 201)) + '\n],\n"count": 200}\n'
    assert len(body) > 20 * 2000
    f = _w(root / "evidence" / "export.json", body)
    assert _intake(root, f) == 3                                   # two keys: which holds the records is asked
    assert _intake(root, f, "--records-key", "data") == 0
    e = _entries(root)[0]
    assert e["json_shape"] == "an object holding the array of records" and e["records_key"] == "data"
    assert e["records_parsed"] == 200 and e["records_rejected"] == 0
    g = _w(root / "evidence" / "only.json",
           '{"data": [\n' + ",\n".join(json.dumps(rec(i)) for i in range(300, 500)) + "\n]}\n")
    assert _intake(root, g) == 0
    assert _entries(root)[1]["records_parsed"] == 200
    assert main(["verify", str(root)]) == 0


def test_a_records_key_given_twice_stops_the_intake(tmp_path, capsys):
    root = _case(tmp_path)
    body = '{"data": ' + json.dumps([rec(1)]) + ', "next": null, "data": ' + json.dumps([rec(2), rec(3)]) + "}"
    f = _w(root / "evidence" / "export.json", body)
    assert _intake(root, f, "--records-key", "data") == 3
    assert "gives the key 'data' (--records-key) 2 times" in capsys.readouterr().err
    assert _intake(root, f) == 3
    assert "gives the key 'data' more than once" in capsys.readouterr().err
    assert _entries(root) == []
    assert main(["sendgrid", "inspect", str(f), "--records-key", "data"]) == 3


def test_an_element_that_is_not_an_object_is_a_rejected_record(tmp_path, capsys):
    root = _case(tmp_path)
    f = _w(root / "evidence" / "export.json", json.dumps({"data": [rec(1), "text", 5, None, [rec(9)], rec(2)]}))
    assert _intake(root, f) == 1
    e = _entries(root)[0]
    assert e["records_parsed"] == 2 and e["records_rejected"] == 4
    assert _rows(root, "SELECT line, error_type, error_message FROM sg_reject ORDER BY line") == [
        (2, "NOT AN OBJECT", "a JSON string, not a record object"),
        (3, "NOT AN OBJECT", "a JSON number, not a record object"),
        (4, "NOT AN OBJECT", "the JSON value null, not a record object"),
        (5, "NOT AN OBJECT", "a JSON array, not a record object")]
    assert e["reject_line_numbers"].startswith("record numbers in the array")
    assert main(["verify", str(root)]) == 0


def test_a_record_that_is_not_valid_json_is_named_by_its_number_and_line(tmp_path, capsys):
    root = _case(tmp_path)
    good = [json.dumps(rec(i)) for i in range(1, 4)]
    body = '{"data": [\n' + ",\n".join(good[:2] + ['{"processed": 17, "event": nope}'] + good[2:]) + "\n]}"
    f = _w(root / "evidence" / "export.json", body)
    for opts in ([], ["--records-key", "data"]):
        assert _intake(root, f, *opts) == 3
        err = capsys.readouterr().err
        assert "record 3 of the array under the key 'data' (it starts on line 4) is not valid JSON" in err
        assert "nothing was stored" in err
    g = _w(root / "evidence" / "array.json", "[\n" + ",\n".join(good[:1] + ["{]"]) + "\n]")
    assert _intake(root, g) == 3
    assert "record 2 of the array (it starts on line 3) is not valid JSON" in capsys.readouterr().err
    h = _w(root / "evidence" / "cut.json", "[" + ",".join(good))
    assert _intake(root, h) == 3
    assert "the array is cut: the file ends inside it" in capsys.readouterr().err
    t = _w(root / "evidence" / "tail.json", json.dumps([rec(1)]) + "\n" + json.dumps(rec(2)))
    assert _intake(root, t) == 3
    assert "text follows the JSON array of records (line 2)" in capsys.readouterr().err
    assert _entries(root) == [] and _rows(root, "SELECT count(*) FROM sg_event") == [(0,)]


def test_one_object_that_can_be_a_record_or_the_holder_is_refused_with_both_ways_on(tmp_path, capsys):
    root = _case(tmp_path)
    one = rec(1, attachments=[{"name": "a.pdf"}])
    f = _w(root / "evidence" / "one.json", json.dumps(one))
    assert _intake(root, f) == 3
    err = capsys.readouterr().err
    assert "--records-key KEY" in err and "put it in a JSON array in a copy of the file" in err
    g = _w(root / "evidence" / "one-in-array.json", json.dumps([one]))
    assert _intake(root, g) == 0
    assert _entries(root)[0]["column_notes"]["attachments"] == activity_json.NESTED_NOTE
    # records whose only arrays hold no objects are records
    h = _w(root / "evidence" / "lines.jsonl", _jsonl([rec(2, categories=["a"]), rec(3, categories=[])]))
    assert _intake(root, h) == 0


# ----- records that cannot be stored, and how the rest is read --------------------------------------------------

def test_values_one_after_the_other_are_read_in_bounded_steps(tmp_path, monkeypatch, capsys):
    """A long number in an array is refused at the limit instead of being decoded again and again; white space of
    any length between values is passed; a value over the limit is named."""
    monkeypatch.setattr(activity_json, "MAX_VALUE_BYTES", 5000)
    calls = {"n": 0}
    real = activity_json._Reader.decode

    def counting(self, what):
        calls["n"] += 1
        return real(self, what)
    monkeypatch.setattr(activity_json._Reader, "decode", counting)
    root = _case(tmp_path)
    f = _w(root / "evidence" / "num.json", "[" + "7" * 3_000_000 + "]")
    assert _intake(root, f) == 3
    assert "is a JSON value of more than 5,000 characters" in capsys.readouterr().err
    assert calls["n"] <= 6
    pad = " \n" * 1_500_000
    g = _w(root / "evidence" / "padded.json", pad + "[" + pad + json.dumps(rec(1)) + pad + "," + json.dumps(rec(2))
           + pad + "]" + pad)
    assert _intake(root, g) == 0
    assert _entries(root)[0]["records_parsed"] == 2 and _entries(root)[0]["line_stats"]["lines"] > 7_000_000
    h = _w(root / "evidence" / "lines.jsonl", _jsonl([rec(3)]) + "{" + '"k": 1, ' * 2000 + '"z": 2}\n'
           + _jsonl([rec(4)]) + pad + _jsonl([rec(5)]))
    assert _intake(root, h) == 1
    e = _entries(root)[1]
    assert e["records_parsed"] == 3 and e["records_rejected"] == 1
    assert _rows(root, "SELECT line, error_type, error_message, length(csv_line) FROM sg_reject") == \
        [(2, "INVALID JSON", "the line is longer than 5,000 characters", activity_json.REJECT_TEXT)]
    assert main(["verify", str(root)]) == 0


def test_a_run_of_empty_lines_in_json_lines_is_passed_at_once(tmp_path, monkeypatch):
    """300,000 empty lines between and after JSON Lines records, with LF and CRLF line ends: the reader passes each
    run in one step and reads a line only where one holds something (it read every empty line on its own)."""
    calls = {"n": 0}
    real = activity_json._Reader.read_line

    def counting(self):
        calls["n"] += 1
        return real(self)
    monkeypatch.setattr(activity_json._Reader, "read_line", counting)
    root = _case(tmp_path)
    text = (_jsonl([rec(1)]) + _jsonl([rec(2)]) + "\n" * 100_000 + json.dumps(rec(3)) + "\r\n" + "\r\n" * 100_000
            + json.dumps(rec(4)) + "\n \n\t\r\n" + json.dumps(rec(5)) + "\n" * 100_000)
    f = root / "evidence" / "gaps.jsonl"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(text.encode("utf-8"))
    f.chmod(0o444)
    assert _intake(root, f) in OK
    e = _entries(root)[0]
    assert e["records_parsed"] == 5 and e["records_rejected"] == 0
    assert _rows(root, "SELECT message_id FROM sg_event ORDER BY ordinal") == [(rec(i)["message_id"],)
                                                                               for i in range(1, 6)]
    assert calls["n"] < 50
    assert main(["verify", str(root)]) == 0


def test_numbers_are_stored_as_written_and_deep_or_odd_records_are_rejected_not_fatal(tmp_path, capsys):
    root = _case(tmp_path)
    deep_ok = rec(2, meta={"a": [[[[{"b": 1}]]]]})
    lines = [json.dumps(rec(1)).replace('"processed": 1791244801', '"processed": 1791244801, "n": 1.50, "e": 1e400, '
                                        '"z": -0, "huge": ' + "9" * 5000),
             json.dumps(deep_ok),
             '{"processed": 1791244803, "deep": ' + "[" * 300 + "]" * 300 + "}",
             '{"processed": 1791244804, "deep": ' + "[" * 100000 + "]" * 100000 + "}",
             '{"processed": 1791244805, "event": "open", "event": "click"}',
             '{"processed": 1791244806, "subject": "\\ud800 lone"}',
             '{"processed": 1791244807, "x": NaN}',
             json.dumps(rec(8))]
    f = _w(root / "evidence" / "odd.jsonl", "\n".join(lines) + "\n")
    assert _intake(root, f) == 1
    e = _entries(root)[0]
    assert e["records_parsed"] == 3 and e["records_rejected"] == 5
    assert _rows(root, "SELECT line, error_type FROM sg_reject ORDER BY line") == [
        (3, "INVALID JSON"), (4, "INVALID JSON"), (5, "DUPLICATE KEY"), (6, "INVALID STRING"), (7, "INVALID JSON")]
    raw = _rows(root, "SELECT CAST(raw AS VARCHAR) FROM sg_event WHERE ordinal = 1")[0][0]
    assert '"e":1e400' in raw and '"n":1.50' in raw and '"z":-0' in raw and '"huge":' + "9" * 5000 in raw
    assert "Infinity" not in raw
    assert _rows(root, "SELECT ts_raw, ts_utc IS NOT NULL FROM sg_event WHERE ordinal = 1") == [("1791244801", True)]
    assert main(["verify", str(root)]) == 0
    # a record whose stored form is over the size a stored record may have is rejected, with the reason
    big = _case(tmp_path, "big")
    import valkyrie_ir.sendgrid.activity_json as aj
    old = aj.MAX_VALUE_BYTES
    aj.MAX_VALUE_BYTES = 1000
    try:
        wide = json.dumps(rec(2, subject="\u20ac" * 700), ensure_ascii=False)     # 3 bytes a character
        assert len(wide) < 1000 < 2000 < len(wide.encode())
        g = _w(big / "evidence" / "wide.jsonl", json.dumps(rec(1)) + "\n" + wide + "\n" + json.dumps(rec(3)) + "\n")
        assert _intake(big, g) == 1
        # verify reads the file again as intake read it, so with the same limit
        assert main(["verify", str(big)]) == 0
    finally:
        aj.MAX_VALUE_BYTES = old
    assert _rows(big, "SELECT line, error_type FROM sg_reject") == [(2, "TOO LARGE")]
    assert _entries(big)[0]["records_parsed"] == 2


def test_every_rejected_record_is_stored_and_counted_however_many(tmp_path, capsys):
    """More rejected records than one DuckDB row group holds, and no record without a timestamp: the manifest's
    counts are those of the store."""
    root = _case(tmp_path)
    n = 130_000
    f = _w(root / "evidence" / "many.jsonl", _jsonl([rec(1)]) + '"x"\n' * n + _jsonl([rec(2)]))
    assert _intake(root, f) == 1
    e = _entries(root)[0]
    assert e["records_parsed"] == 2 and e["records_rejected"] == n
    assert _rows(root, "SELECT count(*), count(DISTINCT line), min(line), max(line) FROM sg_reject") == \
        [(n, n, 2, n + 1)]
    assert not list((root / "analysis" / "valkyrie" / "work").glob("*"))      # the work files are removed
    assert main(["verify", str(root)]) == 0


def test_no_record_at_all_and_missing_timestamps(tmp_path, capsys):
    root = _case(tmp_path)
    f = _w(root / "evidence" / "none.json", json.dumps(["a", 1]))
    assert _intake(root, f) == 3
    assert "the file holds no record object (2 value(s) rejected); nothing was stored" in capsys.readouterr().err
    g = _w(root / "evidence" / "empty.json", "  \n ")
    assert _intake(root, g) == 3
    assert "the file is empty or holds only white space" in capsys.readouterr().err
    h = _w(root / "evidence" / "some.jsonl", _jsonl([rec(1), rec(2, processed=None), rec(3, processed=...),
                                                    rec(4, processed="")]))
    assert _intake(root, h) == 1
    e = _entries(root)[0]
    assert (e["records_parsed"], e["records_rejected"], e["ts_unparsed"]) == (2, 2, 1)
    assert _rows(root, "SELECT line, error_type FROM sg_reject ORDER BY line") == \
        [(2, "MISSING TIMESTAMP"), (3, "MISSING TIMESTAMP")]
    assert _rows(root, "SELECT ordinal FROM sg_event ORDER BY 1") == [(1,), (2,)]
    assert main(["verify", str(root)]) == 0


# ----- keys ------------------------------------------------------------------------------------------------------

def test_several_keys_that_name_one_field_are_each_read(tmp_path, capsys):
    root = _case(tmp_path)
    recs = [rec(1), rec(2, email=..., to_email="User2@Harbor.example"),
            rec(3, email="a@harbor.example", to_email="b@harbor.example"),
            rec(4, event="bounce", reason="550 no such user", response="550 5.1.1 rejected"),
            rec(5, event="deferred", response="451 try later"),
            rec(6, email="same@harbor.example", to_email="same@harbor.example")]
    f = _w(root / "evidence" / "export.jsonl", _jsonl(recs))
    assert _intake(root, f) == 1
    io = capsys.readouterr()
    e = _entries(root)[0]
    assert e["column_alternates"] == {"email": ["to_email"], "reason": ["response"]}
    assert e["alias_conflicts"] == {"email": 1, "reason": 1}
    assert e["column_notes"]["to_email"] == "mapped to email in records without 'email'"
    assert "email/to_email->email" in io.out and "reason/response->reason" in io.out
    assert "1 record(s) hold different values (an empty one included) for email under the keys email, to_email" \
        in io.err
    assert _rows(root, "SELECT email, reason FROM sg_event ORDER BY ordinal") == [
        ("user1@harbor.example", None), ("user2@harbor.example", None), ("a@harbor.example", None),
        ("user4@harbor.example", "550 no such user"), ("user5@harbor.example", "451 try later"),
        ("same@harbor.example", None)]
    assert main(["verify", str(root)]) == 0
    # a key named with --map is read alone
    root2 = _case(tmp_path, "second")
    g = _w(root2 / "evidence" / "export.jsonl", _jsonl(recs))
    assert _intake(root2, g, "--map", "to_email=email") in OK
    e = _entries(root2)[0]
    assert e["column_map"]["email"] == "to_email" and "email" not in (e.get("column_alternates") or {})
    assert _rows(root2, "SELECT count(*) FROM sg_event WHERE email IS NULL") == [(3,)]


def test_field_population_counts_the_records_without_a_mapped_key(tmp_path):
    root = _case(tmp_path)
    recs = [rec(1), rec(2, api_key_id=...), rec(3, api_key_id=""), rec(4, api_key_id=..., originating_ip=...)]
    f = _w(root / "evidence" / "export.jsonl", _jsonl(recs))
    assert _intake(root, f) == 0
    assert main(["sendgrid", "report", str(root)]) in OK
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    pop = js["coverage"][0]["field_population"][0]["fields"]
    assert pop["api_key_id"] == {"state": "present", "populated": 1, "empty": 1, "absent": 2}
    assert pop["originating_ip"] == {"state": "present", "populated": 3, "empty": 0, "absent": 1}
    assert pop["message_id"] == {"state": "present", "populated": 4, "empty": 0}
    assert pop["credential_id"] == {"state": "not_in_export"}
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    assert "1 / 1 (2 without the key)" in md
    # the last send's record lacks a key its export has: said as such, not as a missing column
    assert js["summary"]["citations"]["last_processed"]["not_in_record"] == ["originating_ip"]
    assert "not_in_record" not in js["summary"]["citations"]["first_processed"]
    assert "from n/a (this record holds no originating_ip value)" in md and "no originating_ip column" not in md
    # a record without an event, in an export that has the key, is not grouped under a missing column
    root2 = _case(tmp_path, "second")
    g = _w(root2 / "evidence" / "export.jsonl", _jsonl([rec(1), rec(2, event=...), rec(3, event=None)]))
    assert _intake(root2, g) == 0
    assert main(["sendgrid", "report", str(root2)]) in OK
    js = json.loads(sorted((root2 / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    assert sorted(f["event"] for f in js["coverage"][0]["field_population"]) == ["(no event in the record)",
                                                                                "processed"]


def test_key_names_from_the_evidence_are_escaped_and_odd_keys_are_read_or_left_out(tmp_path, capsys):
    root = _case(tmp_path)
    esc = "note\x1b[31m"
    recs = [rec(1, **{esc: "x", "$when": "a", "/path": "b", "": "empty", "*": "star", "nul\x00key": "n",
                      'q"uo\\te': "s", "Subject": "Second subject", "note": 1, "Note": 2})]
    f = _w(root / "evidence" / "export.jsonl", _jsonl(recs))
    assert main(["sendgrid", "inspect", str(f)]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x00" not in out and "'note\\x1b[31m'" in out
    assert "'Subject'" in out and "mapped to subject in records without 'subject'" in out
    assert "Keys that normalize to the same name: note / Note" in out
    assert out.count(activity_json.UNREADABLE_NOTE) == 3
    assert _intake(root, f, "--map", "$when=mx", "--map", "/path=reason", "--map", 'q"uo\\te=url') == 1
    io = capsys.readouterr()
    assert "\x1b" not in io.out + io.err and "\x00" not in io.out + io.err
    assert "repeated column names note / Note" in io.err
    assert "for subject under the keys subject, Subject" in io.err
    e = _entries(root)[0]
    assert e["column_notes"][""] == e["column_notes"]["*"] == e["column_notes"]["nul\x00key"] == \
        activity_json.UNREADABLE_NOTE
    assert _rows(root, "SELECT mx, reason, url, subject FROM sg_event") == [("a", "b", "s", "Your order")]
    assert main(["verify", str(root)]) == 0
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"))
    con.execute("UPDATE sg_event SET mx = 'changed', url = 'changed'")
    con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    out = capsys.readouterr().out
    assert "fail the check of mx" in out and "fail the check of url" in out
    for bad in ("", "*", "nul\x00key"):
        assert main(["sendgrid", "inspect", str(f), "--map", f"{bad}=mx"]) == 3
        err = capsys.readouterr().err
        assert "cannot be read by name" in err and "\x00" not in err


def test_a_key_that_is_blocked_or_left_out_does_not_hide_another_with_the_same_name(tmp_path):
    root = _case(tmp_path)
    recs = [rec(1, Email={"nested": True}), rec(2, Email={"nested": True})]
    f = _w(root / "evidence" / "export.jsonl", _jsonl(recs))
    assert _intake(root, f) == 0
    e = _entries(root)[0]
    assert e["column_notes"]["Email"] == activity_json.NESTED_NOTE and e["column_map"]["email"] == "email"
    assert _rows(root, "SELECT email FROM sg_event ORDER BY ordinal") == [("user1@harbor.example",),
                                                                         ("user2@harbor.example",)]


def test_many_distinct_keys_are_mapped_in_linear_time_and_listed_in_part(tmp_path, capsys):
    root = _case(tmp_path)
    recs = [rec(i, **{f"arg_{i}_{j}": j for j in range(40)}) for i in range(1, 1001)]     # 40,000 distinct keys
    f = _w(root / "evidence" / "wide.jsonl", _jsonl(recs))
    assert _intake(root, f, "--map", "arg_999_7=template_id") == 0
    e = _entries(root)[0]
    assert e["keys_not_listed"] == 40_000 + 8 - len(e["header"])
    assert len(e["header"]) == 8 + activity_json.MAX_KEYS_LISTED + 1 and "arg_999_7" in e["header"]
    assert e["header"][e["column_positions"]["template_id"]] == "arg_999_7"
    assert set(e["column_notes"]) == set(e["header"])
    assert main(["verify", str(root)]) == 0
    g = _w(root / "evidence" / "nots.jsonl", _jsonl([{f"k{i}": i for i in range(3000)}]))
    assert _intake(root, g) == 3
    err = capsys.readouterr().err
    assert "no timestamp key found among its 3,000 key(s)" in err and "k2999" not in err


# ----- inspect ---------------------------------------------------------------------------------------------------

def test_inspect_reads_what_intake_reads(tmp_path, capsys):
    body = {"count": 2, "items": [{"when": T0 + 1, "kind": "processed"}, {"when": T0 + 2, "kind": "delivered"}]}
    f = _w(tmp_path / "wrapped.json", json.dumps(body))
    assert main(["sendgrid", "inspect", str(f)]) == 3
    assert "--records-key KEY" in capsys.readouterr().err
    assert main(["sendgrid", "inspect", str(f), "--records-key", "items", "--map", "when=ts"]) == 0
    out = capsys.readouterr().out
    assert "an object holding the array of records under 'items'" in out and "mapped to ts by --map" in out
    assert main(["sendgrid", "inspect", str(f), "--records-key", "items", "--map", "nope=ts"]) == 3
    assert "--map names keys that the first 2 record(s) do not have" in capsys.readouterr().err
    c = _w(tmp_path / "a.csv", "processed,event\n1791244801,processed\n")
    assert main(["sendgrid", "inspect", str(c), "--records-key", "items"]) == 3
    assert "this file is not JSON" in capsys.readouterr().err
    u = _w(tmp_path / "utf16.json", json.dumps([rec(1)]).encode("utf-16"))
    assert main(["sendgrid", "inspect", str(u)]) == 3
    assert "--encoding utf-16" in capsys.readouterr().err
    assert main(["sendgrid", "inspect", str(u), "--encoding", "utf-16"]) == 0
    assert "mapped to ts" in capsys.readouterr().out


def test_inspect_exits_3_when_reading_stops_at_an_error(tmp_path, capsys):
    f = _w(tmp_path / "cut.json", "[" + json.dumps(rec(1)) + "," + json.dumps(rec(2))[:40])
    assert main(["sendgrid", "inspect", str(f)]) == 3
    io = capsys.readouterr()
    assert "'processed'" in io.out and "Reading stopped at an error after 1 record(s)" in io.out
    assert "error: " in io.err and "is not valid JSON" in io.err
    g = _w(tmp_path / "broken.jsonl", json.dumps(rec(1))[:30] + "\n" + json.dumps(rec(2)) + "\n")
    assert main(["sendgrid", "inspect", str(g)]) == 3
    assert "line 1 is not valid JSON" in capsys.readouterr().err


@pytest.mark.parametrize("bom", [b"\xef\xbb\xbf", b""])
def test_a_byte_order_mark_and_carriage_returns_are_passed(tmp_path, bom):
    root = _case(tmp_path)
    f = _w(root / "evidence" / "win.jsonl", bom + _jsonl([rec(1), rec(2)]).replace("\n", "\r\n").encode())
    assert _intake(root, f) == 0
    assert _entries(root)[0]["records_parsed"] == 2 and main(["verify", str(root)]) == 0
