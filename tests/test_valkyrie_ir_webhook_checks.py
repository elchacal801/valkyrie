"""Event Webhook: the form of a file whose logged POSTs carry a logger's own fields, files that mix forms, batches
without a signature where one is expected, which copy of an event is kept, text of a file in the manifest and in
messages, header values that no request holds, and what the guide states about them.

Fixtures: as in tests/test_valkyrie_ir_webhook.py, the events are built from the field lists of SendGrid's Event
Webhook reference with invented values (.example domains) and signed with test keys; the logged POSTs and the other
inputs are JSON written here to exercise the reader. None is a capture.
"""

import csv
import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from tests import sg_webhook_sign as SG
from tests.test_valkyrie_ir_webhook import (K1, OK, T0, WH, _case, _entries, _intake, _keyfile, _report, _rows,
                                            _snapshot, _states, _w, ev, signed)
from tests.test_valkyrie_ir_webhook_reader import EVENT, _parse
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid.ingest import IntakeError
from valkyrie_ir.sendgrid.webhook import intake as I
from valkyrie_ir.sendgrid.webhook import reader as R
from valkyrie_ir.sendgrid.webhook import signature as S

SIG, TS = "X-Twilio-Email-Event-Webhook-Signature", "X-Twilio-Email-Event-Webhook-Timestamp"
ADDR = "alice.target@victim.example"
GUIDE = Path(__file__).resolve().parent.parent / "docs" / "sendgrid-triage.md"


def _files_holding(root: Path, text: str) -> list[str]:
    """The files of the case outside evidence/ and the store that hold ``text``."""
    out = subprocess.run(["grep", "-rIl", "--binary-files=text", "-e", text, str(root)], capture_output=True,
                         text=True).stdout.split()
    return sorted(o[len(str(root)) + 1:] for o in out if "/evidence/" not in o and not o.endswith(".duckdb"))


def _results(root: Path) -> Path:
    return sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]


def _post(events, d=K1, ts=str(T0 + 30), **more) -> dict:
    body, sig, ts = signed(events, d, ts)
    return {"headers": {SIG: sig, TS: ts}, "body": body.decode(), **more}


def _lines(posts) -> str:
    return "".join(json.dumps(x) + "\n" for x in posts)


# ----- the form of a file ------------------------------------------------------------------------------------------

def test_a_logged_post_with_fields_of_its_logger_is_read_as_a_post(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    post = _post([ev(1), ev(2, "delivered"), ev(3, "click")], event="webhook_received", level="info",
                 time="2026-10-06T00:00:31Z", sg_event_id="log-1")
    _w(e / "app.jsonl", _lines([post, post]))
    _keyfile(e, K1)
    assert _intake(root, e / "app.jsonl", "--public-key-file", str(e / "key.txt")) == 0
    entry = _entries(root)[0]
    assert entry["form"] == "batch-log" and entry["signature_states"] == {"valid": 2}
    assert (entry["records_parsed"], entry["records_rejected"]) == (6, 0)
    assert _rows(root, "SELECT count(*), count(DISTINCT email) FROM sg_webhook_event") == [(6, 3)]
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("post, is_post", [
    ({"event": "received", "headers": {}, "body": "x"}, True),
    ({"event": "received", "headers": [["A", "b"]], "body": "x"}, True),
    ({"event": "received", "body_b64": "W10="}, True),
    ({"sg_event_id": "x", "body": [dict(EVENT)]}, True),
    ({"event": "received", "body": ' \r\n[{"event":"open"}]'}, True),
    ({"body": "anything"}, True),
    ({"event": "processed", "sg_event_id": "e", "body": "a custom argument"}, False),
    ({"event": "processed", "body": "a custom argument", "headers": "also one"}, False),
    ({"event": "processed"}, False),
    ([1], False),
])
def test_what_is_a_logged_post(post, is_post):
    assert I._is_post(post) is is_post


def test_an_event_with_a_custom_argument_named_body_stays_an_event():
    e1 = dict(EVENT, body="hello", headers="x")
    p, sink = _parse((json.dumps(e1) + "\n" + json.dumps(dict(EVENT, sg_event_id="e2"))).encode())
    assert p.form == "events-only" and [r[2] for r in sink.rows] == ["#1", "#2"] and not p.rejects
    assert sink.rows[0][4]["body"] == "hello"
    # and in a body of events every object with 'event' is an event, whatever else it holds
    body = json.dumps([EVENT, dict(EVENT, sg_event_id="e2", body="[1]", headers={"a": "b"})])
    p, sink = _parse(body.encode())
    assert p.form == "raw-body" and len(sink.rows) == 2 and not p.rejects


@pytest.mark.parametrize("text, said", [
    # events, then a logged POST
    (json.dumps(EVENT) + "\n" + json.dumps({"headers": {}, "body": json.dumps([EVENT])}),
     r"value 2 \(line 2\) is a logged POST .* in a file of event objects without their bodies"),
    # events, then a POST body
    (json.dumps(EVENT) + "\n\n" + json.dumps([EVENT]),
     r"value 2 \(line 3\) is a JSON array of event objects \(a POST body\), in a file of event objects"),
    # events, then an array of logged POSTs
    (json.dumps(EVENT) + json.dumps([{"body": "[]"}]),
     r"value 2 \(line 1\) is a JSON array of logged POSTs, in a file of event objects"),
    # logged POSTs, then an event
    (json.dumps({"body": json.dumps([EVENT])}) + "\n" + json.dumps({"x": 1}) + "\n" + json.dumps(EVENT),
     r"value 3 \(line 3\) is an event object without its POST body, in a file of logged POSTs"),
    # logged POSTs, then a POST body
    (json.dumps({"body": json.dumps([EVENT])}) + "\n" + json.dumps([EVENT]),
     r"value 2 \(line 2\) is an event object without its POST body, in a file of logged POSTs"),
    # an array of logged POSTs with an event among them
    (json.dumps([{"body": json.dumps([EVENT])}, EVENT]),
     r"value 2 \(line 1\) is an event object without its POST body, in a file of logged POSTs"),
    # POST bodies, then a logged POST, an event, an array of logged POSTs
    (json.dumps([EVENT]) + "\r\n" + json.dumps({"headers": {}, "body": json.dumps([EVENT])}),
     r"value 2 \(line 2\) is a logged POST .* in a file of POST bodies"),
    (json.dumps([EVENT]) + "\r\n" + json.dumps(EVENT),
     r"value 2 \(line 2\) is an event object without its POST body, in a file of POST bodies"),
    (json.dumps([EVENT]) + "\r\n" + json.dumps([{"body": "[]"}]),
     r"value 2 \(line 2\) is a JSON array of logged POSTs .* in a file of POST bodies"),
])
def test_a_file_that_mixes_forms_is_refused_naming_the_value_and_its_line(text, said):
    for size in (1 << 20, 7):
        with pytest.raises(IntakeError, match=said + r".*not a mix.*nothing was stored"):
            _parse(text.encode(), size)


def test_values_that_are_no_batch_do_not_refuse_a_file_of_any_form():
    e2 = dict(EVENT, sg_event_id="e2")
    p, sink = _parse((json.dumps(EVENT) + ' {"x":1} [1,{"event":"a"}] [] [[' + json.dumps(EVENT) + "]] "
                      + json.dumps(e2)).encode(), 5)
    assert p.form == "events-only" and [r[2] for r in sink.rows] == ["#1", "#6"]
    assert [r[2] for r in p.rejects] == ["#2", "#3", "#4", "#5"]
    p, sink = _parse(_lines([{"body": json.dumps([EVENT])}, {"x": 1}, 5, [3]]).encode())
    assert p.form == "batch-log" and [b["events"] for b in p.batches] == [1, 0, 0, 0]


def test_the_line_of_a_value_is_counted_over_the_chunks_and_a_byte_order_mark():
    data = ("\ufeff\n\n" + json.dumps(EVENT) + "\r\n\n \n" + json.dumps({"headers": {}, "body": "[]"})).encode()
    for size in (1, 3, 1 << 20):
        with pytest.raises(IntakeError, match=r"value 2 \(line 6\)"):
            _parse(data, size)


def test_a_mixed_file_is_refused_at_intake_with_nothing_stored(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    _w(e / "mixed.jsonl", json.dumps(ev(1)) + "\n" + json.dumps(_post([ev(2), ev(3)])) + "\n")
    capsys.readouterr()
    assert _intake(root, e / "mixed.jsonl") == 3
    assert "value 2 (line 2) is a logged POST" in capsys.readouterr().err
    assert _entries(root) == []


# ----- a body with an element that is no object ----------------------------------------------------------------

def test_a_body_with_an_element_that_is_no_object_says_how_many_events_it_holds(tmp_path, capsys):
    p, sink = _parse(json.dumps([EVENT, 7, dict(EVENT, sg_event_id="e2"), {"x": 1}]).encode())
    assert [b["events"] for b in p.batches] == [0] and not sink.rows and p.void_events == 2
    assert p.rejects == [[1, 1, "#1", "not a JSON array of event objects (element 1 is a JSON number; of its 4 "
                                      "element(s) 2 are event objects, and none of them is stored); SendGrid posts a "
                                      "JSON array of event objects"]]
    p, _ = _parse(_lines([{"body": json.dumps([EVENT, "x"])}, {"body": json.dumps([5])}]).encode())
    assert "of its 2 element(s) 1 are event objects" in p.rejects[0][3] and p.void_events == 1
    assert p.rejects[1][3].startswith("not one JSON array of event objects (element 0 is a JSON number);")
    root = _case(tmp_path)
    e = root / "evidence"
    _w(e / "b.json", json.dumps([ev(1)]) + json.dumps([ev(2), 7, ev(3)]))
    capsys.readouterr()
    assert _intake(root, e / "b.json") == 1
    assert _entries(root)[0]["event_objects_in_batches_without_events"] == 2
    assert "Their bodies hold 2 event object(s)" in capsys.readouterr().err
    guide = " ".join(GUIDE.read_text().split())
    assert "the whole body is one rejected record and none of its events is stored" in guide


# ----- batches without a signature where one is expected ---------------------------------------------------------

def _three_posts(e: Path) -> None:
    """A signed POST, one with a malformed signature header and one without signature headers."""
    body, _sig, ts = signed([ev(7, "click"), ev(8, "open")])
    log = [_post([ev(1), ev(2, "delivered")], webhook_id=WH),
           {"headers": {SIG: "AAAA", TS: ts}, "body": body.decode(), "webhook_id": WH},
           {"headers": {"User-Agent": "curl/8"}, "body": SG.body([ev(9, "bounce")]).decode(), "webhook_id": WH}]
    _w(e / "l.jsonl", _lines(log))


def test_a_post_without_a_signature_needs_attention_when_a_key_is_in_the_case(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    _three_posts(e)
    _keyfile(e, K1)
    capsys.readouterr()
    assert _intake(root, e / "l.jsonl", "--public-key-file", str(e / "key.txt")) == 1
    err = capsys.readouterr().err
    assert "WARNING: evidence 1: 2 batch(es) holding 3 event(s) carry no signature that can be checked" in err
    entry = _entries(root)[0]
    assert entry["signature_states"] == {"valid": 1, "not checkable": 2}
    assert entry["batches_unsigned_where_expected"] == 2 and entry["events_in_batches_unsigned_where_expected"] == 3
    assert main(["sendgrid", "report", str(root)]) == 1
    md, js = _report(root)
    b = js["webhook"]
    assert (b["batches_unsigned_where_expected"], b["events_in_batches_unsigned_where_expected"]) == (2, 3)
    assert (b["events_kept"], b["events_unverified"]) == (5, 3)
    items = {i["text"]: i["attention"] for i in js["headline_items"] if i["text"].startswith("Event Webhook")}
    (text,) = [t for t in items if "carry no signature that can be checked" in t]
    assert items[text] is True and "2 batch(es) holding 3 event(s)" in text
    assert any("3 of the 5 event(s) analyzed are unverified" in t for t in items)
    assert "Of the 5 event(s) analyzed, 3 are unverified" in md
    reasons = {r["batch_index"]: r["signature_reason"] for r in b["batch_rows"]}
    assert "a malformed signature header; a signature is expected" in reasons[2]
    assert "a signature header missing; a signature is expected" in reasons[3]
    assert "expected" not in reasons[1]
    assert main(["sendgrid", "report", str(root), "--shareable"]) == 1
    sjs = json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text())
    assert sjs["webhook"]["events_unverified"] == 3 and sjs["webhook"]["batches_unsigned_where_expected"] == 2
    assert main(["verify", str(root)]) == 0


def test_other_signed_batches_of_the_file_make_a_signature_expected_without_a_key(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    _three_posts(e)
    capsys.readouterr()
    assert _intake(root, e / "l.jsonl") == 1
    entry = _entries(root)[0]
    assert entry["signature_states"] == {"not checkable": 2, "not checked": 1}
    assert entry["batches_unsigned_where_expected"] == 2
    assert "carry no signature that can be checked" in capsys.readouterr().err


def test_posts_without_signatures_and_no_key_are_a_note_only(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    _w(e / "l.jsonl", _lines([{"headers": {"User-Agent": "x"}, "body": SG.body([ev(1)]).decode()},
                              {"body": SG.body([ev(2)]).decode()}]))
    capsys.readouterr()
    assert _intake(root, e / "l.jsonl") == 0
    assert "carry no signature" not in capsys.readouterr().err
    assert _entries(root)[0]["batches_unsigned_where_expected"] == 0
    _md, js = _report(root)
    assert js["webhook"]["batches_unsigned_where_expected"] == 0 and js["webhook"]["events_unverified"] == 2
    # a snapshot with the webhook's key comes into the case: the report now expects a signature
    assert _snapshot(root, "snap", K1) in OK
    _md, js = _report(root)
    assert js["webhook"]["batches_unsigned_where_expected"] == 2
    assert any(i["attention"] and "carry no signature that can be checked" in i["text"] for i in js["headline_items"])


def test_which_batches_carry_no_signature_that_can_be_read():
    base = {"form": "batch-log", "signature_state": "not checkable", "events": 2, "headers_total": 2,
            "signature_header": SG.sign(K1, "1", b"x"), "ts_header": "1", "body_sha256": "0" * 64}
    gap = I.signature_gap
    assert gap(dict(base, headers_total=None)) == "no request headers"
    assert gap(dict(base, signature_header=None)) == "a signature header missing"
    assert gap(dict(base, ts_header=None)) == "a signature header missing"
    assert gap(dict(base, signature_header="AAAA")) == "a malformed signature header"
    assert gap(base) == "a signature header that cannot be read"          # given twice with two values
    assert gap(dict(base, body_sha256=None)) is None                      # a body saved as parsed JSON
    assert gap(dict(base, events=0)) is None                              # a probe
    assert gap(dict(base, form="events-only")) is None
    assert gap(dict(base, signature_state="not checked")) is None
    rows = [dict(base, webhook_id="a", signature_header=None), dict(base, webhook_id="b", signature_header=None)]
    assert [b["webhook_id"] for b, _ in I.expected_unsigned(rows, lambda wid: wid == "b")] == ["b"]
    rows.append(dict(base, webhook_id="c", signature_state="invalid"))
    assert [b["webhook_id"] for b, _ in I.expected_unsigned(rows, lambda wid: False)] == ["a", "b"]


# ----- which copy of an event is kept ----------------------------------------------------------------------------

def _forged_copy(e: Path, body: bytes, name: str = "f.jsonl") -> None:
    """An events-only file with a copy of event 2 that differs in its url, and a smaller SHA-256 than ``body``."""
    forged = dict(ev(2, "click", t=T0 + 200), url="https://other.example/x")
    pad = 0
    while True:
        data = (json.dumps(forged) + "\n" + " " * pad).encode()
        if hashlib.sha256(data).hexdigest() < hashlib.sha256(body).hexdigest():
            break
        pad += 1
    _w(e / name, data)


def test_the_copy_from_a_batch_with_a_valid_signature_is_kept(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    body, sig, ts = signed([ev(1), ev(2, "click", t=T0 + 200)])
    _w(e / "a.json", body)
    _w(e / "a.headers.txt", SG.headers_block(sig, ts))
    _keyfile(e, K1)
    assert _intake(root, e / "a.json", "--public-key-file", str(e / "key.txt")) == 0
    _forged_copy(e, body)
    assert _intake(root, e / "f.jsonl") == 0
    assert _entries(root)[1]["sha256"] < _entries(root)[0]["sha256"]
    assert main(["sendgrid", "report", str(root)]) == 1
    md, js = _report(root)
    d = js["webhook"]["duplicates"]
    assert (d["repeats_removed"], d["differing_copies"], d["differing_copies_kept_valid"],
            d["differing_copies_valid_left_out"]) == (1, 1, 1, 0)
    assert js["webhook"]["events_unverified"] == 0
    (row,) = list(csv.DictReader((_results(root) / "webhook_duplicates.csv").open()))
    assert (row["kind"], row["kept_evidence_id"], row["copy_evidence_id"]) == ("differing copy", "1", "2")
    assert (row["kept_signature_state"], row["copy_signature_state"]) == ("valid", "not checkable")
    # the analyzed record is the signed one
    assert "other.example" not in md and "other.example" not in json.dumps(js)
    assert any(i["attention"] and "1 of them were left out for a copy from a batch with a valid signature"
               in i["text"] for i in js["headline_items"])


def test_without_a_valid_copy_the_first_by_file_hash_is_kept_and_a_later_key_is_said(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    body, sig, ts = signed([ev(1), ev(2, "click", t=T0 + 200)])
    _w(e / "a.json", body)
    _w(e / "a.headers.txt", SG.headers_block(sig, ts))
    assert _intake(root, e / "a.json", "--webhook-id", WH) == 1          # not checked: no key in the case yet
    _forged_copy(e, body)
    assert _intake(root, e / "f.jsonl") == 0
    _md, js = _report(root)
    d = js["webhook"]["duplicates"]
    assert (d["differing_copies"], d["differing_copies_kept_valid"], d["differing_copies_valid_left_out"]) == (1, 0, 0)
    (row,) = list(csv.DictReader((_results(root) / "webhook_duplicates.csv").open()))
    assert (row["kept_evidence_id"], row["kept_signature_state"], row["copy_signature_state"]) == \
        ("2", "not checkable", "not checked")
    # the key comes into the case later: the report finds the batch valid, and says its copy was left out
    assert _snapshot(root, "snap", K1) in OK
    _md, js = _report(root)
    d = js["webhook"]["duplicates"]
    assert (d["differing_copies_kept_valid"], d["differing_copies_valid_left_out"]) == (0, 1)
    (row,) = list(csv.DictReader((_results(root) / "webhook_duplicates.csv").open()))
    assert (row["kept_evidence_id"], row["kept_signature_state"], row["copy_signature_state"]) == \
        ("2", "not checkable", "valid")
    assert any(i["attention"] and "were left out for a copy that is not" in i["text"] for i in js["headline_items"])
    assert main(["verify", str(root)]) == 0


# ----- header values no request holds ------------------------------------------------------------------------------

def _surrogate_posts() -> dict:
    body, sig, ts = signed([ev(1), ev(2, "delivered")])
    bj = json.dumps(body.decode())
    return {
        "ts": '{"headers": {"%s": "%s", "%s": "17\\ud800"}, "body": %s}' % (SIG, sig, TS, bj),
        "sig": '{"headers": {"%s": "\\ud800", "%s": "1"}, "body": %s}' % (SIG, TS, bj),
        "ua": '{"headers": {"User-Agent": "a\\ud800b", "Content-Type": "x\\udfff"}, "body": %s}' % bj,
        "name": '{"headers": {"X-\\ud800": "1"}, "body": %s}' % bj,
        "pairs": '{"headers": [["X-\\udc00", "1"], ["User-Agent", "\\ud800"]], "body": %s}' % bj,
        "recv": '{"headers": {}, "received_utc": "2026\\ud800", "body": %s}' % bj,
        "wid": '{"headers": {}, "webhook_id": "wh\\ud800", "body": %s}' % bj,
    }


@pytest.mark.parametrize("name", sorted(_surrogate_posts()))
def test_an_unpaired_surrogate_escape_in_a_header_does_not_stop_the_file(tmp_path, name):
    root = _case(tmp_path)
    e = root / "evidence"
    good = _post([ev(5), ev(6)])
    _w(e / "l.jsonl", _surrogate_posts()[name] + "\n" + json.dumps(good) + "\n")
    _keyfile(e, K1)
    assert _intake(root, e / "l.jsonl", "--public-key-file", str(e / "key.txt")) in OK
    assert _states(root, 1) == [(1, "not checkable"), (2, "valid")]
    assert _rows(root, "SELECT count(*) FROM sg_webhook_event") == [(4,)]
    (row,) = _rows(root, "SELECT signature_reason, ts_header, user_agent, content_type, header_names, received_raw, "
                         "webhook_id FROM sg_webhook_batch WHERE batch_index = 1")
    if name in ("ts", "sig"):
        which = "Timestamp" if name == "ts" else "Signature"
        assert row[0].startswith(f"the X-Twilio-Email-Event-Webhook-{which} header holds an unpaired surrogate escape")
    assert {"ua": row[2:4] == ("a\ufffdb", "x\ufffd"), "name": row[4] == ["X-\ufffd"],
            "pairs": row[4] == ["X-\ufffd", "User-Agent"] and row[2] == "\ufffd",
            "recv": row[5] == "2026\ufffd", "wid": row[6] is None}.get(name, True)
    assert main(["sendgrid", "report", str(root)]) in OK
    assert main(["verify", str(root)]) == 0


def test_header_blocks_keep_no_unpaired_surrogate():
    b = R.headers_of(R.loads('{"X-\\ud800": "1", "user-agent": "\\udfffz", "%s": "\\ud800", "%s": "1"}' % (SIG, TS)))
    assert b["names"][0] == "X-\ufffd" and b["kept"] == {"user-agent": "\ufffdz", R.TIMESTAMP: "1"}
    assert b["problem"] == "the X-Twilio-Email-Event-Webhook-Signature header holds an unpaired surrogate escape"
    json.dumps(b, ensure_ascii=False).encode("utf-8")
    assert R.utf8("a\ud800b\udfff") == "a\ufffdb\ufffd" and R.utf8("plain \U0001f600") == "plain \U0001f600"


def test_a_status_line_in_a_headers_file_is_not_shown_beyond_its_code():
    with pytest.raises(R.ReadError) as x:
        R.header_blocks(f"HTTP/1.1 200 OK {ADDR}\r\nA: b\r\n".encode(), "h.txt")
    assert "(HTTP/1.1 200)" in str(x.value) and ADDR not in str(x.value)


# ----- text of a file in the manifest, in messages and in the audit log ------------------------------------------

def test_text_of_a_file_does_not_reach_the_manifest_or_the_audit_log(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    events = [ev(1, rcpt=ADDR), ev(2, "delivered", rcpt=ADDR, **{ADDR: "custom", "campaign": "x"}),
              ev(3, "open " + ADDR, rcpt=ADDR)]
    post = _post(events, webhook_id=ADDR, received_utc="2026-10-06T00:01:00Z " + ADDR)
    post["headers"].update({"User-Agent": "probe " + ADDR, "X-Rcpt-" + ADDR: "1"})
    _w(e / "log.jsonl", _lines([post, _post([ev(4)], webhook_id="wh-b")]))
    _keyfile(e, K1)
    capsys.readouterr()
    assert _intake(root, e / "log.jsonl", "--public-key-file", str(e / "key.txt")) in OK
    out = capsys.readouterr()
    assert ADDR not in out.out + out.err
    entry = _entries(root)[0]
    assert entry["webhook_ids"] == ["<email>", "wh-b"] and entry["webhook_ids_total"] == 2
    assert entry["webhook_ids_sha256"] == I.ids_sha256([ADDR, "wh-b"])
    keys = {x["key"] for x in entry["extra_keys"]}
    assert "campaign" in keys and any(k.startswith("key ") and "not shown" in k for k in keys) and len(keys) == 2
    assert _files_holding(root, ADDR) == []
    # a file that is refused: of the keys of its first value only the plain names are shown
    _w(e / "probe.json", json.dumps({ADDR: 1, "x": 2, "198.51.100.7": 3, "a b": 4}))
    assert _intake(root, e / "probe.json") == 3
    err = capsys.readouterr().err
    assert "with the keys x and 3 key(s) whose names are not shown" in err and ADDR not in err
    assert "198.51.100.7" not in err
    assert _files_holding(root, ADDR) == []
    assert main(["sendgrid", "report", str(root)]) in OK
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    assert _files_holding(root, ADDR) == []
    assert main(["verify", str(root)]) == 0


def test_verify_compares_the_stored_webhook_ids_with_the_hash_in_the_manifest(tmp_path, capsys):
    import duckdb
    root = _case(tmp_path)
    e = root / "evidence"
    _w(e / "log.jsonl", _lines([_post([ev(1)], webhook_id=ADDR), _post([ev(2)], webhook_id="wh-b")]))
    assert _intake(root, e / "log.jsonl") in OK
    assert main(["verify", str(root)]) == 0
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"))
    con.execute("UPDATE sg_webhook_batch SET webhook_id = 'bob.other@victim.example' WHERE batch_index = 1")
    con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    out = capsys.readouterr()
    assert "the webhooks of the store's Event Webhook batches differ from the manifest" in out.out + out.err


def test_a_webhook_id_given_at_intake_is_masked_in_the_manifest_and_verify_reads_with_it(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    body, sig, ts = signed([ev(1), ev(2)])
    _w(e / "a.json", body)
    _w(e / "a.headers.txt", SG.headers_block(sig, ts))
    assert _intake(root, e / "a.json", "--webhook-id", "hook of " + ADDR) in OK
    entry = _entries(root)[0]
    assert entry["webhook_id_option"] == "hook of <email>"
    assert entry["webhook_id_option_sha256"] == hashlib.sha256(("hook of " + ADDR).encode()).hexdigest()
    assert _rows(root, "SELECT DISTINCT webhook_id FROM sg_webhook_batch") == [("hook of " + ADDR,)]
    assert _files_holding(root, ADDR) == []
    assert main(["verify", str(root)]) == 0


def test_a_key_source_in_the_manifest_masks_the_snapshot_label_and_the_webhook_id(tmp_path):
    keys, notes = I._keys_of([{"public_key": SG.public_key_b64(K1), "webhook_id": "wh " + ADDR,
                               "snapshot": "label " + ADDR, "evidence_id": 3},
                              {"public_key": "AAAA", "webhook_id": ADDR, "snapshot": "S", "evidence_id": 4}])
    assert keys[0]["source"] == f"configuration snapshot label {ADDR} (evidence 3), webhook wh {ADDR}"
    assert keys[0]["source_shown"] == "configuration snapshot label <email> (evidence 3), webhook wh <email>"
    assert len(notes) == 1 and ADDR not in notes[0] and "webhook <email>" in notes[0]


def test_the_hint_of_a_refused_file_shows_plain_key_names_only():
    assert I._hint({}) == " without keys"
    assert I._hint({"alpha": 1, "smtp-id": 2}) == " with the keys alpha, smtp-id"
    assert I._hint({ADDR: 1}) == " with 1 key(s) whose names are not shown (they are not plain names)"
    hint = I._hint({"alpha": 1, "user at victim dot example": 2, "20261006": 3, "x" * 41: 4, "\u202eab": 5})
    assert hint.startswith(" with the keys alpha and ") and "victim" not in hint and "\u202e" not in hint


# ----- options ---------------------------------------------------------------------------------------------------

def test_a_key_file_is_refused_for_events_without_their_bodies_and_a_webhook_id_is_recorded(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    _w(e / "events.jsonl", json.dumps(ev(1)) + "\n" + json.dumps(ev(2, "open")) + "\n")
    _keyfile(e, K1)
    capsys.readouterr()
    assert _intake(root, e / "events.jsonl", "--public-key-file", str(e / "key.txt")) == 3
    assert "--public-key-file gives the key that the signatures of POST bodies are checked with" \
        in capsys.readouterr().err
    assert _entries(root) == []
    assert _intake(root, e / "events.jsonl", "--webhook-id", WH) == 0
    assert _rows(root, "SELECT form, webhook_id FROM sg_webhook_batch") == [("events-only", WH)]
    _md, js = _report(root)
    assert {r["webhook"] for r in js["webhook"]["event_types"] if r["events"]} == {WH}
    assert main(["verify", str(root)]) == 0


def test_what_the_guide_says_of_the_options_and_the_forms_is_what_the_code_does():
    guide = " ".join(GUIDE.read_text().split())
    assert S.MAX_KEY_TEXT == 4096 and "the key text holds at most 4,096 characters" in guide
    assert "It is refused for an events-only file" in guide
    assert "for a file of any of the three forms" in guide
    assert "because the body was saved as parsed JSON, not as the bytes received" in guide
    p, sink = _parse(json.dumps({"headers": {SIG: SG.sign(K1, "1", b"x"), TS: "1"}, "body": [EVENT]}).encode())
    assert p.batches[0]["signature_reason"] == "the body was saved as parsed JSON, not as the bytes received"
    assert len(sink.rows) == 1
    assert "One form per file." in guide and "naming the value and its line" in guide
    with pytest.raises(S.MalformedKey, match="longer than 4,096 characters"):
        S.load_public_key("A" * 4097)
