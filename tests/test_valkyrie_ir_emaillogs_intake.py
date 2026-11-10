"""Intake of Email Logs API JSON (--source sendgrid-email-logs): recognition, the files read with a response file,
refusals, rejected records, repeated pulls, 'show' and 'verify'.

Every input is synthetic, built by tests/sg_emaillogs_fixtures.py (schema-derived from tsg_logs_v3.json, not a
capture).
"""

import gzip
import hashlib
import json
import os
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

import duckdb
import pytest

from tests import sg_emaillogs_fixtures as F
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid.emaillogs import query as Q
from valkyrie_ir.sendgrid.emaillogs import reader as R

SRC = ["--source", "sendgrid-email-logs"]


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _evidence(root: Path) -> list[dict]:
    return json.loads((root / "case.json").read_text())["evidence"]


def _db(root: Path):
    return duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)


def _lock(folder: Path) -> None:
    for f in folder.iterdir():
        f.chmod(0o444)


def _pull(root: Path, sc=None):
    sc = sc or F.scenario(requests=2, per_request=2)
    ev = root / "evidence"
    F.write_pull(ev, "logs", [F.search_response(sc["messages"])], bodies=[F.search_body(F.T0, F.T0 + 900)],
                 headers=[F.header_block(proxy=True)])
    F.write_pull(ev, "details", sc["details"],
                 lines=[f"GET https://api.sendgrid.com/v3/logs/{d['sg_message_id']}" for d in sc["details"]],
                 headers=[F.header_block() for _ in sc["details"]])
    _lock(ev)
    return sc


def test_search_and_detail_files_are_read_with_the_files_kept_next_to_them(tmp_path, capsys):
    root = _case(tmp_path)
    _pull(root)
    ev = root / "evidence"
    assert main(["intake", str(root), str(ev / "logs.json"), str(ev / "details.json"), *SRC]) == 0
    out = capsys.readouterr().out
    assert "logs.request.json (request body)" in out and "details.request.txt (request)" in out
    assert "1 search(es), 0 message detail(s), 0 failed" in out
    s, d = _evidence(root)
    assert s["responses"] == {"search": 1, "detail": 0, "error": 0} and s["messages_parsed"] == 4
    assert "column_map" not in s   # search messages are summaries, not activity records
    assert d["responses"] == {"search": 0, "detail": 4, "error": 0} and d["events_parsed"] == 12
    assert d["column_map"]["ts"] == "events[].timestamp" and "credential_id" in d["fields_not_in_export"]
    assert {x["role"] for x in s["sidecars"]} == {"headers", "request body"}
    assert s["search_windows"] == {"count": 1, "earliest_utc": "2026-10-06T00:00:00Z",
                                   "latest_utc": "2026-10-06T00:15:00Z"}
    con = _db(root)
    try:
        r = con.execute("SELECT kind, http_status, date_utc, subuser_id, window_lo_incl, window_hi_incl, limit_value, "
                        "messages, full_page, query_state, CAST(ratelimit AS VARCHAR) FROM sg_logs_response "
                        "WHERE evidence_id = 1").fetchone()
        assert r[:2] == ("search", 200) and r[3] == "" and r[4] is True and r[5] is False
        assert r[6:10] == (1000, 4, False, "read") and "x-ratelimit-reset" in r[10]
        ev_rows = con.execute("SELECT event, recv_msgid, client_ip, protocol, recipient_count, size, api_key_id, "
                              "useragent FROM sg_logs_event WHERE event = 'received' ORDER BY ordinal").fetchall()
        assert ev_rows[0] == ("received", F.recv_msgid(0), "192.0.2.10", "HTTP", 2, 4096, "kA1b2C3d4",
                              "sendgrid/6.12.5;python")
        # ordinals run across the message and event records of a file, in file order
        ords = con.execute("SELECT list(ordinal ORDER BY ordinal) FROM (SELECT ordinal FROM sg_logs_message "
                           "WHERE evidence_id = 2 UNION ALL SELECT ordinal FROM sg_logs_event WHERE evidence_id = 2)"
                           ).fetchone()[0]
        assert ords == list(range(1, 17))
    finally:
        con.close()
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("form", ["array", "jsonl", "pretty", "gzip"])
def test_every_value_form_gives_the_same_records(tmp_path, form):
    root = _case(tmp_path)
    sc = F.scenario(requests=2, per_request=2)
    ev = root / "evidence"
    responses = [F.search_response(sc["messages"])] + sc["details"]
    bodies = [F.search_body(F.T0, F.T0 + 900)] + [{} for _ in sc["details"]]
    if form == "array":
        (ev / "logs.json").write_text(" [ " + " ,\n ".join(json.dumps(r) for r in responses) + " ] \n")
        (ev / "logs.request.json").write_text("".join(json.dumps(b) + "\n" for b in bodies))
    else:
        F.write_pull(ev, "logs", responses, bodies=bodies, gz=form == "gzip", pretty=form == "pretty",
                     joiner="\n" if form != "pretty" else "\n\n")
    _lock(ev)
    name = "logs.json.gz" if form == "gzip" else "logs.json"
    assert main(["intake", str(root), str(ev / name), *SRC]) == 0
    e = _evidence(root)[0]
    assert e["responses"] == {"search": 1, "detail": 4, "error": 0}
    assert (e["messages_parsed"], e["events_parsed"], e["records_rejected"]) == (8, 12, 0)
    assert e["sidecars"][0]["path"] == "evidence/logs.request.json"
    con = _db(root)
    try:
        # the stored record is the same canonical JSON whatever the white space of the file
        raws = [r[0] for r in con.execute("SELECT CAST(raw AS VARCHAR) FROM sg_logs_message ORDER BY ordinal").fetchall()]
        assert json.loads(raws[0]) == sc["messages"][0] and " " not in raws[0].replace("Invoice", "")[:40]
        kinds = con.execute("SELECT kind, count(*) FROM sg_logs_message GROUP BY 1 ORDER BY 1").fetchall()
        assert kinds == [("detail", 4), ("search", 4)]
        assert con.execute("SELECT count(*) FROM sg_logs_response WHERE byte_length > 0").fetchone()[0] == 5
    finally:
        con.close()
    assert main(["verify", str(root)]) == 0


NOT_LOGS = [
    (json.dumps([{"date": "2026-10-06", "stats": [{"metrics": {"processed": 1}}]}]), "a Stats API response"),
    (json.dumps({"messages": [{"msg_id": "abc.filter", "to_email": "a@harbor.example", "status": "delivered"}]}),
     "an Email Activity API response"),
    ("<html><body>502 Bad Gateway</body></html>", "an HTML or XML page"),
    ("", "the file is empty"),
    ("  \n", "the file is empty"),
    ("[]", "holds no response"),
    (json.dumps("just a string"), "is a JSON string, not an Email Logs response"),
    (json.dumps({"result": []}), "not an Email Logs response"),
    (json.dumps({"messages": []}) + "\n{\"messages\": [", "not JSON at line 2"),
    (json.dumps({"errors": [{"message": "authorization required"}]}), "every response in the file is an error"),
]


@pytest.mark.parametrize("content,why", NOT_LOGS)
def test_files_that_are_not_email_logs_responses_are_refused(tmp_path, capsys, content, why):
    root = _case(tmp_path)
    p = root / "evidence" / "other.json"
    p.write_text(content)
    p.chmod(0o444)
    capsys.readouterr()
    assert main(["intake", str(root), str(p), *SRC]) == 3
    err = capsys.readouterr().err
    assert why in err and "nothing was stored" in err
    assert _evidence(root) == []


def test_invalid_utf8_is_refused(tmp_path, capsys):
    root = _case(tmp_path)
    p = root / "evidence" / "logs.json"
    p.write_bytes(b'{"messages": [{"subject": "caf\xe9"}]}')
    q = root / "evidence" / "wide.json"
    q.write_bytes(json.dumps({"messages": []}).encode("utf-16"))
    assert main(["intake", str(root), str(p), *SRC]) == 3
    assert "is not valid UTF-8 (byte 31)" in capsys.readouterr().err    # the place of the byte, counted from 1
    assert main(["intake", str(root), str(q), *SRC]) == 3
    assert "starts with a UTF-16 byte order mark" in capsys.readouterr().err
    assert main(["intake", str(root), str(q), *SRC, "--encoding", "utf-16"]) == 3    # the option is not read here
    assert "--encoding does not apply to --source sendgrid-email-logs" in capsys.readouterr().err


def test_sidecar_counts_must_match_the_responses(tmp_path, capsys):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=1, per_request=2)
    F.write_pull(ev, "details", sc["details"], lines=["GET https://api.sendgrid.com/v3/logs/x"],
                 headers=[F.header_block(), F.header_block(), F.header_block()])
    _lock(ev)
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "details.json"), *SRC]) == 3
    err = capsys.readouterr().err
    assert "holds 2 response(s), but the files read with it hold 3 response headers and 1 request lines" in err
    assert _evidence(root) == []
    con = _db(root)
    try:
        assert con.execute("SELECT count(*) FROM sg_logs_response").fetchone()[0] == 0
    finally:
        con.close()


def test_failed_responses_are_recorded_and_their_records_not_read(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=2, per_request=1)
    with_messages = dict(F.error_body("partial failure"), messages=sc["messages"][:1])
    responses = [F.search_response(sc["messages"]),      # 200
                 F.error_body(),                         # 429 with an error body
                 F.search_response(sc["messages"]),      # 502: a body with messages, kept as failed
                 with_messages,                          # an error body that also holds a message
                 {"errors": [], "messages": sc["messages"][:1]}]   # an empty 'errors' list is no error
    F.write_pull(ev, "logs", responses, bodies=[F.search_body(F.T0, F.T0 + 900)] * 5,
                 headers=[F.header_block(), F.header_block(429), F.header_block(502), F.header_block(),
                          F.header_block()])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    e = _evidence(root)[0]
    assert e["responses"] == {"search": 2, "detail": 0, "error": 3} and e["messages_parsed"] == 3
    assert e["records_rejected"] == 3
    assert [x["http_status"] for x in e["failed_responses"]] == [429, 502, 200]
    assert e["failed_responses"][1]["error_message"] == "HTTP status 502"
    con = _db(root)
    try:
        rows = con.execute("SELECT response_index, kind, http_status, query_state, messages, records_rejected, "
                           "error_message FROM sg_logs_response ORDER BY 1").fetchall()
        assert [r[1] for r in rows] == ["search", "error", "error", "error", "search"]
        assert rows[1][3] == "read" and rows[1][4] is None and rows[1][6].startswith("Too many requests")
        assert rows[2][5] == 2 and rows[3][5] == 1
        reasons = dict(con.execute("SELECT json_pointer, reason FROM sg_logs_reject").fetchall())
        assert reasons["#3/messages/1"] == "its response has HTTP status 502"
        assert reasons["#4/messages/0"] == "its response is an error body (a non-empty 'errors' list)"
    finally:
        con.close()
    assert main(["verify", str(root)]) == 0


def test_records_that_cannot_be_stored_are_rejected_with_their_place(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    good = F.search_message(F.sg_message_id(1, 0), "a@harbor.example", F.T0)
    no_id = {k: v for k, v in good.items() if k != "sg_message_id"}
    dup = json.dumps(good).replace('"status": "delivered"', '"status": "delivered", "status": "bounced"')
    surrogate = json.dumps(dict(good, sg_message_id=F.sg_message_id(2, 0))).replace("Invoice", "Invoice \\ud800")
    deep = json.dumps(dict(good, sg_message_id=F.sg_message_id(3, 0), custom=None)).replace(
        "null", "[" * 250 + "]" * 250)
    search = '{"messages": [' + ", ".join([json.dumps(good), json.dumps("text"), json.dumps(no_id), dup, surrogate,
                                           deep, "17"]) + "]}"
    mid = F.sg_message_id(4, 0)
    det = F.detail(mid, "b@harbor.example", [F.received(4, F.T0), {"timestamp": F.T0}, 5,
                                             F.event("processed", F.T0, "b@harbor.example", mid)])
    (ev / "logs.json").write_text(search + "\n" + json.dumps(det) + "\n")
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    e = _evidence(root)[0]
    assert (e["messages_parsed"], e["events_parsed"], e["records_rejected"]) == (2, 2, 8)
    con = _db(root)
    try:
        got = con.execute("SELECT json_pointer, kind, reason FROM sg_logs_reject ORDER BY 1").fetchall()
        flags = con.execute("SELECT records_rejected FROM sg_logs_response ORDER BY response_index").fetchall()
    finally:
        con.close()
    assert got == [("#1/messages/1", "message", "a JSON string, not a message object"),
                   ("#1/messages/2", "message", "no sg_message_id"),
                   ("#1/messages/3", "message", "duplicate key"),
                   ("#1/messages/4", "message", "a string with an unpaired surrogate escape"),
                   ("#1/messages/5", "message", "nested deeper than 200 levels"),
                   ("#1/messages/6", "message", "a JSON number, not a message object"),
                   ("#2/events/1", "event", "no event name"),
                   ("#2/events/2", "event", "a JSON number, not an event object")]
    assert flags == [(6,), (2,)]
    assert main(["verify", str(root)]) == 0


def test_a_repeated_pull_is_read_again_with_its_own_record_ids(tmp_path, capsys):
    root = _case(tmp_path)
    sc = _pull(root)
    ev = root / "evidence"
    (ev / "again").mkdir()
    for name in ("details.json", "details.request.txt", "details.headers.txt"):
        shutil.copy(ev / name, ev / "again" / name)
    _lock(ev / "again")
    assert main(["intake", str(root), str(ev / "details.json"), *SRC]) == 0
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "again" / "details.json"), *SRC]) == 0
    out = capsys.readouterr().out
    assert "same content as evidence 1: read again as a repeated observation" in out
    first, second = _evidence(root)
    assert second["same_content_as"] == 1 and second["sha256"] == first["sha256"]
    assert second["events_parsed"] == first["events_parsed"] == 12
    con = _db(root)
    try:
        ids = con.execute("SELECT evidence_id, list(record_id ORDER BY ordinal) FROM sg_logs_event GROUP BY 1 "
                          "ORDER BY 1").fetchall()
    finally:
        con.close()
    assert len(set(ids[0][1]) | set(ids[1][1])) == 24            # record IDs of their own
    assert ids[0][1][0] == hashlib.sha256(f"{first['sha256']}:2".encode()).hexdigest()
    assert ids[1][1][0] == hashlib.sha256(f"{first['sha256']}:2:2".encode()).hexdigest()
    # the same file at the same path is skipped; nothing is counted twice in the analysis
    assert main(["intake", str(root), str(ev / "again" / "details.json"), *SRC]) == 0
    assert "already in the case with the same SHA-256" in capsys.readouterr().err
    assert len(_evidence(root)) == 2
    assert main(["sendgrid", "report", str(root)]) in (0, 1)
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    assert js["summary"]["totals"]["records"] == 8 and js["email_logs"]["pack_duplicates_removed"] == 8
    assert js["email_logs"]["requests"]["totals"]["requests"] == len({d["events"][0]["recv_msgid"] for d in sc["details"]})
    assert main(["verify", str(root)]) == 0


def test_show_prints_a_message_or_event_record_as_stored(tmp_path, capsys):
    root = _case(tmp_path)
    _pull(root)
    ev = root / "evidence"
    assert main(["intake", str(root), str(ev / "logs.json"), str(ev / "details.json"), *SRC]) == 0
    con = _db(root)
    try:
        msg = con.execute("SELECT record_id FROM sg_logs_message WHERE evidence_id = 1 AND ordinal = 1").fetchone()[0]
        evt = con.execute("SELECT record_id FROM sg_logs_event WHERE event = 'received' ORDER BY evidence_id, "
                          "ordinal LIMIT 1").fetchone()[0]
    finally:
        con.close()
    capsys.readouterr()
    assert main(["show", str(root), msg[:16]]) == 0
    io = capsys.readouterr()
    shown = json.loads(io.out)
    assert shown["evidence_id"] == 1 and shown["parsed_record"] == 1
    assert shown["record"]["to_email"] == "user0x0@harbor.example" and "canonical JSON" in io.err
    assert main(["show", str(root), evt[:16]]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["record"]["event"] == "received" and shown["record"]["client_ip"] == "192.0.2.10"


def _writable_store(root: Path):
    return duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"))


def test_verify_finds_a_changed_stored_field_and_a_changed_file_read_with_it(tmp_path, capsys):
    root = _case(tmp_path)
    _pull(root)
    ev = root / "evidence"
    assert main(["intake", str(root), str(ev / "logs.json"), str(ev / "details.json"), *SRC]) == 0
    con = _writable_store(root)
    con.execute("UPDATE sg_logs_event SET client_ip = '203.0.113.1' WHERE evidence_id = 2 AND event = 'received' "
                "AND ordinal = 2")
    con.execute("UPDATE sg_logs_message SET to_email = 'other@harbor.example' WHERE evidence_id = 1 AND ordinal = 1")
    con.close()
    (ev / "logs.request.json").chmod(0o644)
    (ev / "logs.request.json").write_text(json.dumps(F.search_body(F.T0, F.T0 + 1800)) + "\n")
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    text = capsys.readouterr().out
    assert "event record(s) fail the check of client_ip" in text and "fail the check of to_email" in text
    assert "request body file evidence/logs.request.json SHA-256 is now" in text
    assert "evidence 1: 1 response(s) differ in window_hi_utc from what the evidence file and the files read with it " \
           "give (the first: response 1)" in text


def test_verify_finds_changed_response_bytes(tmp_path, capsys):
    root = _case(tmp_path)
    _pull(root)
    ev = root / "evidence"
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 0
    p = ev / "logs.json"
    p.chmod(0o644)
    p.write_text(p.read_text().replace("Invoice", "Invoicf", 1))     # the same length, other bytes
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    text = capsys.readouterr().out
    assert "evidence 1: 1 response(s) no longer match the SHA-256 recorded for their bytes" in text
    assert "the sg_logs_message rows (4) differ from the records the evidence file gives (4) in number, order, " \
           "place or content" in text
    p.write_text("<html>gone</html>")
    assert main(["verify", str(root)]) == 1
    assert "the evidence file or a file read with it no longer reads as at intake" in capsys.readouterr().out


def test_pack_options(tmp_path, capsys):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=1, per_request=1)
    (ev / "one.json").write_text(json.dumps(sc["details"][0]) + "\n")
    (ev / "two.json").write_text(json.dumps(F.search_response(sc["messages"])) + "\n")
    (ev / "bodies.txt").write_text(json.dumps(F.search_body(F.T0, F.T0 + 900)) + "\n")
    (ev / "h.txt").write_text(F.header_block(date=F.T0 + 5000))
    _lock(ev)
    url = f"GET https://api.sendgrid.com/v3/logs/{sc['details'][0]['sg_message_id']}?subuser=4242"
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "one.json"), *SRC, "--records-key", "k"]) == 3
    assert "--records-key does not apply to --source sendgrid-email-logs" in capsys.readouterr().err
    assert main(["intake", str(root), str(ev / "one.json"), *SRC, "--requested-start", "2026-10-06"]) == 3
    assert "of these options it takes only --assume-tz" in capsys.readouterr().err
    assert main(["intake", str(root), str(ev / "one.json"), *SRC, "--webhook-id", "w"]) == 3
    assert "--webhook-id does not apply to --source sendgrid-email-logs" in capsys.readouterr().err
    assert main(["intake", str(root), str(ev / "one.json"), str(ev / "two.json"), *SRC, "--request", url]) == 3
    assert "--request names what is read with one response file" in capsys.readouterr().err
    assert main(["intake", str(root), str(ev / "one.json"), *SRC, "--request", "not a request"]) == 3
    assert "is not a request line" in capsys.readouterr().err
    assert main(["intake", str(root), str(ev / "one.json"), *SRC, "--request", url, "--headers",
                 str(ev / "h.txt")]) == 0
    assert main(["intake", str(root), str(ev / "two.json"), *SRC, "--request-body", str(ev / "bodies.txt")]) == 0
    one, two = _evidence(root)
    assert one["request"] == url and [x["role"] for x in one["sidecars"]] == ["headers"]
    assert [x["path"] for x in two["sidecars"]] == ["evidence/bodies.txt"]
    con = _db(root)
    try:
        assert con.execute("SELECT subuser_id, request_line, date_utc IS NOT NULL FROM sg_logs_response "
                           "WHERE evidence_id = 1").fetchone() == ("4242", url, True)
        assert con.execute("SELECT query_state, window_hi_utc IS NOT NULL FROM sg_logs_response "
                           "WHERE evidence_id = 2").fetchone() == ("read", True)
    finally:
        con.close()
    assert main(["verify", str(root)]) == 0
    # a search body that is not in the case's evidence folder or next to the file is refused
    outside = tmp_path / "bodies.json"
    outside.write_text(json.dumps(F.search_body(F.T0, F.T0 + 900)) + "\n")
    (ev / "three.json").write_text(json.dumps(F.search_response([])) + "\n")
    assert main(["intake", str(root), str(ev / "three.json"), *SRC, "--request-body", str(outside)]) == 3
    assert "is neither in the folder of three.json nor in an evidence folder of the case" in capsys.readouterr().err


def test_named_like_a_file_read_with_another_is_skipped(tmp_path, capsys):
    root = _case(tmp_path)
    _pull(root)
    ev = root / "evidence"
    capsys.readouterr()
    files = sorted(str(p) for p in ev.glob("logs*"))          # logs.headers.txt, logs.json, logs.request.json
    assert main(["intake", str(root), *files, *SRC]) == 0
    err = capsys.readouterr().err
    assert err.count("skipped: named like a file that is read with the file it belongs to") == 2
    assert [e["path"] for e in _evidence(root)] == ["evidence/logs.json"]


def test_query_reading():
    lo, hi = F.iso(F.T0), F.iso(F.T0 + 900)
    q = Q.read_body(F.search_body(F.T0, F.T0 + 900, statuses=["Delivered", "bounced"], extra="to_email = 'a@b.example'"))
    assert (q["query_state"], q["statuses"], q["other_filters"], q["subuser_id"]) == ("read", ["bounced", "delivered"],
                                                                                    1, "")
    assert (q["window_lo_incl"], q["window_hi_incl"], q["limit_value"], q["limit_state"]) == (True, False, 1000, "read")
    assert Q.read_body(F.search_body(F.T0, F.T0 + 900, lo_op=">", hi_op="<="))["window_hi_incl"] is True
    # several bounds: the tightest; a bound without a zone is UTC, one with an offset is converted
    q = Q.read_query(f'sg_message_id_created_at > TIMESTAMP "{lo}" AND sg_message_id_created_at >= TIMESTAMP '
                     f'"2026-10-06T02:05:00+02:00" AND sg_message_id_created_at < "2026-10-06 00:15:00.500"')
    assert q["state"] == "read" and Q.W.lo_text(q["lo"]) == "2026-10-06T00:05:00Z"
    assert Q.W.hi_text(q["hi"]) == "2026-10-06T00:15:00.500000Z"
    assert Q.read_query("status IN ('delivered') AND status IN ('bounced')")["statuses"] == []
    assert Q.read_query("categories IN ('a', 'b') AND reason = 'x'")["other"] == 2
    assert Q.read_body({})["query_state"] == "read" and Q.read_body({})["limit_state"] == "default"
    assert Q.read_body({"query": None, "limit": 10})["window_lo_utc"] is None
    for bad in (f'sg_message_id_created_at >= TIMESTAMP "{lo}" OR status IN (\'x\')',
                f'(sg_message_id_created_at >= TIMESTAMP "{lo}")', f'sg_message_id_created_at = TIMESTAMP "{hi}"',
                'sg_message_id_created_at > TIMESTAMP "yesterday"', "status = 'delivered'", "to_email LIKE 'a%'",
                "status IN ('a') AND", "unknown_field = 'x'", "status IN ()", "subject = 'it''s'"):
        assert Q.read_query(bad)["state"] == "not understood", bad
    assert Q.read_body({"query": 5})["query_state"] == "not understood"
    assert Q.read_body(["not", "an", "object"])["query_state"] == "not understood"
    assert Q.read_body(dict(F.search_body(lo, hi), subusers=["1", "2"]))["query_state"] == "not understood"
    assert Q.read_body(dict(F.search_body(lo, hi), subusers=["77"]))["subuser_id"] == "77"
    for limit, want in ((1, (1, "read")), (1000, (1000, "read")), (5000, (5000, "above the documented maximum")),
                        (0, (None, "not understood")), (-5, (None, "not understood")), ("1000", (None, "not understood")),
                        (True, (None, "not understood")), (10.5, (None, "not understood")), (None, (None, "not understood"))):
        assert Q.read_limit({"limit": limit}) == want, limit
    # a long query is read in one pass
    long = " AND ".join(["to_email = 'a@b.example'"] * 20000)
    assert Q.read_query(long)["other"] == 20000


def test_reader_offsets_and_hashes_are_those_of_the_bytes(tmp_path):
    a = json.dumps(F.search_response([F.search_message("M1.recvd-a.0", "jos\u00e9@harbor.example", F.T0)]),
                   ensure_ascii=False)
    b = json.dumps(F.error_body("caf\u00e9"), ensure_ascii=False)
    c = json.dumps(F.search_response([]))
    data = ("\ufeff \n" + a + "\r\n\n[ " + b + " ,\t" + c + " ]\n").encode("utf-8")
    got = R.responses(data, "f")
    assert len(got) == 3
    for x, text in zip(got, (a, b, c)):
        piece = data[x["byte_offset"]:x["byte_offset"] + x["byte_length"]]
        assert piece == text.encode("utf-8") and x["response_sha256"] == hashlib.sha256(piece).hexdigest()
    # numbers are kept as written, and a key given twice keeps every value
    v = R.loads('{"a": 1.50, "b": -0, "c": 12345678901234567890123, "d": 1, "d": 2}')
    assert isinstance(v, R.DupDict) and v.repeated == {"d": ["1", "2"]}
    assert R.stored({"a": v["a"], "b": v["b"], "c": v["c"]}) == ('{"a":1.50,"b":-0,"c":12345678901234567890123}', None)
    assert R.stored(v) == (None, "duplicate key")
    with pytest.raises(ValueError):
        R.loads('{"a": NaN}')
    # white space before, between and inside an array of responses is skipped without reading it twice
    wide = ("[" + " " * 200_000 + c + " " * 200_000 + "," + "\n" * 200_000 + c + "]").encode()
    assert len(R.responses(wide, "f")) == 2


def test_header_blocks():
    data = (F.header_block(proxy=True) + "HTTP/1.1 100 Continue\r\n\r\n" + F.header_block(429, date=F.T0)
            + F.header_block(extra={"Authorization": "Bearer SG.secret", "set-cookie": "k=v"})).encode()
    blocks = R.header_blocks(b"\xef\xbb\xbf" + data, "h")
    assert [b["status"] for b in blocks] == [200, 429, 200]       # the proxy's answer and 100 Continue are skipped
    assert blocks[1]["date_raw"] == "Tue, 06 Oct 2026 00:00:00 GMT" and str(blocks[1]["date_utc"]) == "2026-10-06 00:00:00"
    assert blocks[0]["ratelimit"] == {"x-ratelimit-limit": "600", "x-ratelimit-remaining": "599",
                                      "x-ratelimit-reset": "1791331260"}
    assert "Authorization" in blocks[2]["names"] and "SG.secret" not in json.dumps(blocks, default=str)
    assert "k=v" not in json.dumps(blocks, default=str)
    with pytest.raises(R.ReadError, match="does not start with an HTTP status line"):
        R.header_blocks(b"date: today\r\n", "h")
    assert R.header_blocks(b"HTTP/2 200\r\ndate: not a date\r\n\r\n", "h")[0]["date_utc"] is None
    assert R.request_lines(b"\xef\xbb\xbfGET https://api.sendgrid.com/v3/logs/a\n\nGET https://x.example/b?subuser=7\n",
                           "r") == ["GET https://api.sendgrid.com/v3/logs/a", "GET https://x.example/b?subuser=7"]
    assert R.request_subuser("GET https://x.example/b?subuser=7") == "7" and R.request_subuser("GET https://x/b") == ""
    with pytest.raises(R.ReadError) as e:
        R.request_lines(b"GET https://x.example/a\x1b[31m b\n", "r")
    assert "\x1b" not in str(e.value)


def test_gzip_damage_is_refused(tmp_path, capsys):
    root = _case(tmp_path)
    ev = root / "evidence"
    whole = gzip.compress((json.dumps(F.search_response([])) + "\n").encode() * 50, mtime=0)
    (ev / "cut.json.gz").write_bytes(whole[:len(whole) // 2])
    _lock(ev)
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "cut.json.gz"), *SRC]) == 3
    assert "the gzip stream is damaged or truncated" in capsys.readouterr().err
    assert _evidence(root) == []


def test_creation_times_with_a_zone_an_offset_or_none(tmp_path, capsys):
    root = _case(tmp_path)
    ev = root / "evidence"
    msgs = [F.search_message("A.recvd-a.0", "a@harbor.example", "2026-10-06T00:00:01Z"),
            F.search_message("B.recvd-a.0", "b@harbor.example", "2026-10-06T02:00:02+02:00"),
            F.search_message("C.recvd-a.0", "c@harbor.example", "2026-10-06 00:00:03"),
            F.search_message("D.recvd-a.0", "d@harbor.example", "soon"),
            F.search_message("E.recvd-a.0", "e@harbor.example", "1999-01-01T00:00:00Z")]
    F.write_pull(ev, "utc", [F.search_response(msgs)], bodies=[F.search_body(F.T0, F.T0 + 900)])
    # Read in Europe/Berlin the time without a zone is 22:00:03 UTC of the day before: the window holds it.
    F.write_pull(ev, "local", [F.search_response(msgs[2:3])], bodies=[F.search_body(F.T0 - 7200, F.T0 + 900)])
    _lock(ev)
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "utc.json"), *SRC]) == 1
    io = capsys.readouterr()
    assert "2 search message(s) have a creation time that could not be read or is implausible" in io.err
    assert "1 creation time(s) carry no zone and were read in UTC" in io.err
    assert main(["intake", str(root), str(ev / "local.json"), *SRC, "--assume-tz", "Europe/Berlin"]) == 0
    con = _db(root)
    try:
        rows = con.execute("SELECT evidence_id, sg_message_id, CAST(created_utc AS VARCHAR), created_assumed_tz, "
                           "created_raw FROM sg_logs_message ORDER BY 1, ordinal").fetchall()
    finally:
        con.close()
    assert [r[2] for r in rows] == ["2026-10-06 00:00:01", "2026-10-06 00:00:02", "2026-10-06 00:00:03", None, None,
                                    "2026-10-05 22:00:03"]
    assert [r[3] for r in rows] == [False, False, True, False, False, True] and rows[3][4] == "soon"
    assert _evidence(root)[1]["assume_tz"] == "Europe/Berlin"
    assert main(["verify", str(root)]) == 0


def test_a_received_event_without_an_api_key_id(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    mid_a, mid_b = F.sg_message_id(1, 0), F.sg_message_id(2, 0)
    absent = F.detail(mid_a, "a@harbor.example", [F.received(1, F.T0, api_key_id=None),
                                                  F.event("processed", F.T0, "a@harbor.example", mid_a)], api_key_id="")
    del absent["api_key_id"]
    empty = F.detail(mid_b, "b@harbor.example", [F.received(2, F.T0 + 5, api_key_id=""),
                                                 F.event("processed", F.T0 + 5, "b@harbor.example", mid_b)],
                     api_key_id="")
    F.write_pull(ev, "details", [absent, empty])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "details.json"), *SRC]) == 0
    con = _db(root)
    try:
        keys = con.execute("SELECT api_key_id FROM sg_logs_event WHERE event = 'received' ORDER BY ordinal").fetchall()
    finally:
        con.close()
    assert keys == [(None,), ("",)]                 # absent and empty are kept apart
    assert main(["sendgrid", "report", str(root)]) in (0, 1)
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    t = js["email_logs"]["requests"]["totals"]
    assert (t["requests"], t["key_absent"], t["key_empty"], t["api_keys"]) == (2, 1, 1, 0)
    assert any("2 send request(s) carry no API key ID (1 an empty api_key_id, 1 none)" in h for h in js["headline"])


CHANGES = [
    ("UPDATE sg_logs_response SET window_hi_utc = window_hi_utc + INTERVAL 1 HOUR", "window_hi_utc"),
    ("UPDATE sg_logs_response SET full_page = true", "full_page"),
    ("UPDATE sg_logs_response SET statuses = ['delivered']", "statuses"),
    ("UPDATE sg_logs_response SET subuser_id = '99'", "subuser_id"),
    ("UPDATE sg_logs_response SET http_status = 200", "http_status"),
    ("UPDATE sg_logs_response SET limit_value = 10", "limit_value"),
    ("UPDATE sg_logs_response SET byte_offset = byte_offset + 1", "byte_offset"),
    ("UPDATE sg_logs_response SET date_utc = date_utc - INTERVAL 40 DAY", "date_utc"),
]


@pytest.mark.parametrize("change,column", CHANGES)
def test_verify_reads_the_responses_again_and_finds_a_changed_response_row(tmp_path, capsys, change, column):
    root = _case(tmp_path)
    ev = root / "evidence"
    msgs = [F.search_message(F.sg_message_id(1, 0), "a@harbor.example", F.T0)]
    F.write_pull(ev, "logs", [F.search_response(msgs), F.error_body()],
                 bodies=[F.search_body(F.T0, F.T0 + 900), F.search_body(F.T0 + 900, F.T0 + 1800)],
                 headers=[F.header_block(), F.header_block(429)])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    assert main(["verify", str(root)]) == 0
    con = _writable_store(root)
    con.execute(change + " WHERE response_index = 2")
    con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    assert f"evidence 1: 1 response(s) differ in {column} from what the evidence file and the files read with it " \
           f"give (the first: response 2)" in capsys.readouterr().out


def test_verify_finds_records_and_rejects_that_differ_from_the_evidence(tmp_path, capsys):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=2, per_request=1)
    F.write_pull(ev, "logs", [F.search_response(sc["messages"] + ["not a message"])],
                 bodies=[F.search_body(F.T0, F.T0 + 900)])
    F.write_pull(ev, "details", sc["details"])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), str(ev / "details.json"), *SRC]) == 1
    assert main(["verify", str(root)]) == 0
    con = _writable_store(root)
    # a reject removed (with the manifest's count left as it is), two event records swapped, a record number reused
    con.execute("UPDATE sg_logs_reject SET reason = 'other' WHERE evidence_id = 1")
    a, b = [r[0] for r in con.execute("SELECT ordinal FROM sg_logs_event WHERE evidence_id = 2 AND response_index = 1 "
                                      "ORDER BY ordinal LIMIT 2").fetchall()]
    con.execute("UPDATE sg_logs_event SET ordinal = -1 WHERE evidence_id = 2 AND ordinal = ?", [a])
    con.execute("UPDATE sg_logs_event SET ordinal = ? WHERE evidence_id = 2 AND ordinal = ?", [a, b])
    con.execute("UPDATE sg_logs_event SET ordinal = ? WHERE evidence_id = 2 AND ordinal = -1", [b])
    con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    text = capsys.readouterr().out
    assert "evidence 1: the rejected records in the store (1) differ from those the evidence file gives (1)" in text
    assert "evidence 2: the sg_logs_event rows (6) differ from the records the evidence file gives (6) in number, " \
           "order, place or content" in text
    assert "evidence 2: 2 event record(s) fail the check of record_id" in text
    con = _writable_store(root)
    con.execute("DELETE FROM sg_logs_message WHERE evidence_id = 1 AND ordinal = 2")
    con.close()
    assert main(["verify", str(root)]) == 1
    assert "evidence 1: store has 1 sg_logs_message row(s), manifest says 2" in capsys.readouterr().out
    assert main(["sendgrid", "report", str(root)]) == 3          # the report refuses a store that differs
    assert "the evidence store does not match the manifest" in capsys.readouterr().err


def test_verify_passes_for_records_with_unusual_text(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    mid = F.sg_message_id(1, 0)
    odd = F.search_message(mid, "  MiXed@Harbor.Example ", F.T0, subject="tab\there \u202e rtl \u00e9 \U0001f600 'q' \\ \"d\"",
                           status=" Delivered ")
    text = json.dumps(F.search_response([odd]), ensure_ascii=False)
    text = text.replace('"status": " Delivered "', '"status": " Delivered ", "reason": 550, "extra": 1.50, "n": -0')
    events = [F.received(1, F.T0, recipient_count=3, size=2048), F.event("processed", F.T0, "MiXed@Harbor.Example", mid)]
    det = json.dumps(F.detail(mid, "mixed@harbor.example", events, asm_group_id=12))
    det = det.replace(f'"timestamp": {F.T0}, "client_ip"', f'"timestamp": {F.T0}.0, "client_ip"')
    assert f"{F.T0}.0" in det
    (ev / "logs.json").write_text(text + "\n" + det + "\n", encoding="utf-8")
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1     # the search has no request body
    assert _evidence(root)[0]["records_rejected"] == 0
    con = _db(root)
    try:
        m = con.execute("SELECT to_email, status, reason, CAST(raw AS VARCHAR) FROM sg_logs_message WHERE kind = "
                        "'search'").fetchone()
        e = con.execute("SELECT ts_raw, CAST(ts_utc AS VARCHAR), recipient_count, size, email FROM sg_logs_event "
                        "ORDER BY ordinal").fetchall()
        asm = con.execute("SELECT asm_group_id FROM sg_logs_message WHERE kind = 'detail'").fetchone()[0]
    finally:
        con.close()
    assert m[:3] == ("mixed@harbor.example", "delivered", "550")      # a number in a text field, as written
    assert '"extra":1.50' in m[3] and '"n":-0' in m[3]
    assert e[0][:4] == (f"{F.T0}.0", "2026-10-06 00:00:00", 3, 2048) and e[1][4] == "mixed@harbor.example"
    assert asm == "12"
    assert main(["verify", str(root)]) == 0


def test_a_response_that_gives_messages_twice_is_failed_and_its_records_rejected(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    m1 = F.search_message(F.sg_message_id(1, 0), "a@harbor.example", F.T0)
    m2 = F.search_message(F.sg_message_id(2, 0), "b@harbor.example", F.T0 + 1)
    good = F.search_response([m1])
    text = (json.dumps(good) + "\n" + '{"messages": [' + json.dumps(m1) + '], "messages": [' + json.dumps(m2) + ","
            + json.dumps(m1) + "]}\n")
    mid = F.sg_message_id(3, 0)
    evs = [F.event("processed", F.T0, "c@harbor.example", mid), F.event("delivered", F.T0 + 1, "c@harbor.example", mid)]
    det = ('{"sg_message_id": "' + mid + '", "events": ' + json.dumps(evs[:1]) + ', "events": ' + json.dumps(evs)
           + "}\n")
    (ev / "logs.json").write_text(text + det)
    (ev / "logs.request.json").write_text("".join(json.dumps(F.search_body(F.T0, F.T0 + 900)) + "\n"
                                                  for _ in range(3)))
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    e = _evidence(root)[0]
    assert e["responses"] == {"search": 1, "detail": 1, "error": 1} and e["messages_parsed"] == 1
    assert e["records_rejected"] == 7   # 3 messages in two copies of 'messages'; the detail and its 3 events
    reasons = [x["reason"] for x in e["reject_examples"]]
    assert reasons[:3] == ["its response gives 'messages' 2 times (this is copy 1)",
                           "its response gives 'messages' 2 times (this is copy 2)",
                           "its response gives 'messages' 2 times (this is copy 2)"]
    assert sum("'events' 2 times" in r for r in reasons) == 3
    con = _db(root)
    try:
        rows = con.execute("SELECT kind, error_message, records_rejected, query_state FROM sg_logs_response "
                           "ORDER BY response_index").fetchall()
        assert [r[0] for r in rows] == ["search", "error", "detail"]
        assert rows[1][1].startswith("the response gives 'messages' 2 times") and rows[1][2:] == (3, "read")
        assert rows[2][2] == 4
        assert con.execute("SELECT count(*) FROM sg_logs_event").fetchone()[0] == 0
    finally:
        con.close()
    assert main(["verify", str(root)]) == 0


def test_a_detail_whose_received_event_is_rejected_counts_as_without_a_received_event(tmp_path, capsys):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=3, per_request=1)
    d0, d1, d2 = sc["details"]
    t0 = json.dumps(d0).replace('"event": "received",', '"event": "received", "client_ip": "192.0.2.99",', 1)
    t2 = json.dumps(d2).replace('"subject": "Invoice"', '"subject": "Invoice", "subject": "Other"', 1)
    (ev / "details.json").write_text(t0 + "\n" + json.dumps(d1) + "\n" + t2 + "\n")
    _lock(ev)
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "details.json"), *SRC]) == 1
    c = capsys.readouterr()
    assert "2 without a received event" in c.out + c.err
    e = _evidence(root)[0]
    assert e["details_without_received"] == 2 and e["details_without_processed"] == 1
    con = _db(root)
    try:
        flags = con.execute("SELECT response_index, has_received, has_processed FROM sg_logs_response ORDER BY 1"
                            ).fetchall()
        stored = con.execute("SELECT count(*) FROM sg_logs_event WHERE event = 'received'").fetchone()[0]
    finally:
        con.close()
    assert flags == [(1, False, True), (2, True, True), (3, False, False)] and stored == 1


def test_a_deeply_nested_response_is_refused_with_the_reason(tmp_path, capsys):
    root = _case(tmp_path)
    p = root / "evidence" / "deep.json"
    p.write_text('{"messages": ' + "[" * 100_000 + "]" * 100_000 + "}")
    p.chmod(0o444)
    capsys.readouterr()
    assert main(["intake", str(root), str(p), *SRC]) == 3
    err = capsys.readouterr().err
    assert "is nested too deeply to read" in err and "Traceback" not in err


def test_an_error_body_that_repeats_its_keys_rejects_every_copy(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    m = json.dumps(F.search_message(F.sg_message_id(1, 0), "a@harbor.example", F.T0))
    bad = ('{"errors": [], "messages": [' + m + '], "errors": [{"message": "first"}, {"message": "second"}], '
           '"messages": [' + m + ", " + m + "]}")
    (ev / "logs.json").write_text(json.dumps(F.search_response([])) + "\n" + bad + "\n")
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    e = _evidence(root)[0]
    assert e["responses"] == {"search": 1, "detail": 0, "error": 1} and e["records_rejected"] == 3
    assert e["failed_responses"][0]["error_message"] == "first; second"
    assert [x["reason"] for x in e["reject_examples"]] == [
        "its response is an error body (a non-empty 'errors' list); the response gives 'messages' 2 times, this is "
        "copy 1"] + ["its response is an error body (a non-empty 'errors' list); the response gives 'messages' 2 "
                     "times, this is copy 2"] * 2
    assert main(["verify", str(root)]) == 0


# ----- the user guide's pull recipe --------------------------------------------------------------------------------

GUIDE = Path(__file__).resolve().parents[1] / "docs" / "sendgrid-triage.md"
FAKE_CURL = r'''#!/usr/bin/env python3
"""Stands in for curl in the test of the guide's pull recipe: no network. Each call takes the next numbered entry of
$FAKE_QUEUE (N.body, N.headers, N.rc), writes the body to the -o file and the headers to the -D file, records its
arguments and standard input, and exits with the entry's code."""
import os, sys
from pathlib import Path
q = Path(os.environ["FAKE_QUEUE"])
n = int((q / "next").read_text()) if (q / "next").exists() else 1
(q / "next").write_text(str(n + 1))
args = sys.argv[1:]
(q / f"{n}.argv").write_text("\n".join(args))
(q / f"{n}.stdin").write_text(sys.stdin.read())
rc = int((q / f"{n}.rc").read_text())
for flag, part in (("-o", "body"), ("-D", "headers")):
    if flag in args and rc == 0:
        Path(args[args.index(flag) + 1]).write_bytes((q / f"{n}.{part}").read_bytes())
sys.exit(rc)
'''


def _recipe_functions() -> str:
    """The shell functions of the guide's Email Logs pull recipe (usable, status, search and detail), as written."""
    text = GUIDE.read_text(encoding="utf-8")
    part = text.split("\n### Email Logs\n", 1)[1].split("\n### Account configuration snapshots\n", 1)[0]
    block = next(b for b in part.split("```bash\n")[1:] if "search() {" in b).split("\n```", 1)[0]
    start, end = block.index("usable() {"), block.index("printf 'GET %s\\n' \"$API/scopes\"")
    functions = block[start:end]
    assert all(f"{name}() {{" in functions for name in ("usable", "status", "search", "detail"))
    return functions


def _queue(folder: Path, entries: list[tuple[int, str, bytes]]) -> None:
    folder.mkdir()
    for n, (rc, headers, body) in enumerate(entries, 1):
        (folder / f"{n}.rc").write_text(str(rc))
        (folder / f"{n}.headers").write_text(headers, encoding="utf-8")
        (folder / f"{n}.body").write_bytes(body)


@pytest.mark.skipif(not all(shutil.which(x) for x in ("bash", "awk", "python3", "mktemp")),
                    reason="the recipe needs bash, awk, python3 and mktemp")
def test_the_guides_pull_recipe_keeps_only_usable_responses(tmp_path):
    """The search and detail functions of the guide, run as written against a stand-in for curl: a response that is a
    JSON object with messages, events or errors goes into the three files, one entry each; a proxy's HTML page, an
    empty body, a JSON value of another shape and a failed transfer go into none, and the function names what to
    request again. Intake then reads the files the recipe wrote. The key is passed on standard input only."""
    root = _case(tmp_path)
    logs = root / "evidence" / "email-logs"
    logs.mkdir(parents=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "curl").write_text(FAKE_CURL)
    (bin_dir / "curl").chmod(0o755)
    key = "SG.recipe-test-key"
    m1 = F.search_message(F.sg_message_id(1, 0), "a@harbor.example", F.T0 + 60)
    m2 = F.search_message(F.sg_message_id(2, 0), "b@harbor.example", F.T0 + 960)
    sc = F.scenario(requests=2, per_request=1)
    j = lambda v: json.dumps(v).encode("utf-8")   # noqa: E731
    html = b"<html><body><h1>502 Bad Gateway</h1></body></html>\n"
    queue = tmp_path / "queue"
    _queue(queue, [
        (0, F.header_block(), j(F.search_response([m1]))),            # 1 search: kept
        (0, F.header_block(status=502), html),                         # 2 search: a proxy's HTML page
        (0, F.header_block(), b""),                                    # 3 search: an empty body
        (7, "", b""),                                                  # 4 search: the transfer failed
        (0, F.header_block(status=429), j(F.error_body())),            # 5 search: a JSON error body, kept as failed
        (0, F.header_block(), j([1, 2])),                              # 6 search: JSON of another shape
        (0, F.header_block(), j(F.search_response([m2]))),            # 7 search: kept
        (0, F.header_block(), j(sc["details"][0])),                    # 8 detail: kept
        (0, F.header_block(status=502), html),                         # 9 detail: a proxy's HTML page
        (0, F.header_block(), j(sc["details"][1])),                    # 10 detail: kept
    ])
    windows = [(F.iso(F.T0 + i * 900), F.iso(F.T0 + (i + 1) * 900)) for i in range(7)]
    ids = [sc["details"][0]["sg_message_id"], "not-returned", sc["details"][1]["sg_message_id"]]
    script = (_recipe_functions()
              + "".join(f"search logs {lo} {hi}\n" for lo, hi in windows[:6])
              + f"search logs {windows[6][0]} {windows[6][1]} 73914862\n"
              + f"detail details {ids[0]}\ndetail details {ids[1]}\ndetail details {ids[2]} 73914862\n")
    env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "FAKE_QUEUE": str(queue), "SG_READ_KEY": key,
           "API": "https://api.sendgrid.com/v3", "TMPDIR": str(tmp_path), "HOME": str(tmp_path)}
    run = subprocess.run(["bash", "-c", script], cwd=logs, env=env, capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stderr
    # What the functions say about the four searches and the one detail that got no usable response.
    said = run.stderr.splitlines()
    assert said == [f"no usable response for {windows[1][0]} to {windows[1][1]} (HTTP 502): search it again",
                    f"no usable response for {windows[2][0]} to {windows[2][1]} (HTTP 200): search it again",
                    f"no usable response for {windows[3][0]} to {windows[3][1]} (HTTP none): search it again",
                    f"no usable response for {windows[5][0]} to {windows[5][1]} (HTTP 200): search it again",
                    f"no usable response for {ids[1]} (HTTP 502): request it again"]
    # One entry per kept response in each of the three files, in the same order.
    assert sorted(p.name for p in logs.iterdir()) == ["details.headers.txt", "details.json", "details.request.txt",
                                                       "logs.headers.txt", "logs.json", "logs.request.json"]
    kept = [json.loads(line) for line in (logs / "logs.json").read_text().splitlines()]
    assert kept == [F.search_response([m1]), F.error_body(), F.search_response([m2])]
    bodies = [json.loads(line) for line in (logs / "logs.request.json").read_text().splitlines()]
    assert [Q.read_body(b)["query_state"] for b in bodies] == [Q.READ] * 3
    assert [b.get("subusers") for b in bodies] == [None, None, ["73914862"]] and all(b["limit"] == 1000 for b in bodies)
    assert [(Q.read_body(b)["window_lo_utc"], Q.read_body(b)["window_hi_utc"]) for b in bodies] == \
        [tuple(datetime.strptime(x, "%Y-%m-%dT%H:%M:%SZ") for x in windows[i]) for i in (0, 4, 6)]
    assert [b["status"] for b in R.header_blocks((logs / "logs.headers.txt").read_bytes(), "h")] == [200, 429, 200]
    assert (logs / "details.request.txt").read_text().splitlines() == [
        f"GET https://api.sendgrid.com/v3/logs/{ids[0]}", f"GET https://api.sendgrid.com/v3/logs/{ids[2]}?subuser=73914862"]
    assert len(R.header_blocks((logs / "details.headers.txt").read_bytes(), "h")) == 2
    # The key reaches curl on standard input, never as an argument.
    for n in range(1, 11):
        assert key not in (queue / f"{n}.argv").read_text()
        assert (queue / f"{n}.stdin").read_text().strip() == f"Authorization: Bearer {key}"
    assert not [p for p in tmp_path.glob("tmp*") if p.is_file()]   # the functions remove their temporary files
    # Intake reads what the recipe wrote: the files named like those read with a response file are skipped.
    _lock(logs)
    files = sorted(str(p) for p in logs.glob("logs*.json")) + [str(logs / "details.json")]
    assert len(files) == 3
    assert main(["intake", str(root), *files, *SRC]) == 1   # the failed response needs attention
    ev = {Path(e["path"]).name: e for e in _evidence(root)}
    assert sorted(ev) == ["details.json", "logs.json"]
    assert ev["logs.json"]["responses"] == {"search": 2, "detail": 0, "error": 1}
    assert ev["logs.json"]["messages_parsed"] == 2 and ev["logs.json"]["records_rejected"] == 0
    assert ev["details.json"]["responses"] == {"search": 0, "detail": 2, "error": 0}
    assert main(["verify", str(root)]) == 0
