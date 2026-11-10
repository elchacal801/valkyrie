"""The reader of Event Webhook files (valkyrie_ir.sendgrid.webhook.reader) and the parser over it: byte positions,
values that cross the chunks a file is read in, values nested too deeply to decode, white space, request headers.

Fixtures: built here. The events follow the field lists of SendGrid's Event Webhook reference with invented values
(.example domains); the other inputs are JSON written to exercise the reader, not captures.
"""

import hashlib
import json

import pytest

from valkyrie_ir.sendgrid import activity_json
from valkyrie_ir.sendgrid.ingest import IntakeError
from valkyrie_ir.sendgrid.webhook import intake as I
from valkyrie_ir.sendgrid.webhook import reader as R

EVENT = {"email": "user1@harbor.example", "event": "processed", "sg_event_id": "e1", "timestamp": 1791244801}


def _chunks(data: bytes, size: int):
    return iter([data[i:i + size] for i in range(0, len(data), size)])


class _Sink:
    def __init__(self):
        self.rows, self._mark = [], 0

    def begin(self, batch_index):
        self._mark = len(self.rows)

    def add(self, ordinal, batch_index, pointer, index, data):
        self.rows.append((ordinal, batch_index, pointer, index, json.loads(data)))

    def rollback(self):
        del self.rows[self._mark:]


def _parse(data: bytes, size: int = 1 << 20, blocks=None, webhook_id=None):
    sink = _Sink()
    p = I.parse(_chunks(data, size), 1, sink, "file", blocks, webhook_id, None, [])
    return p, sink


def _deep(levels: int) -> str:
    return "[" * levels + "]" * levels


# ----- the stream --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("size", [1, 2, 3, 5, 7, 64])
def test_byte_positions_and_hashes_are_those_of_the_bytes_whatever_the_chunks(size):
    values = ['{"a":"\u00e9\u20ac\U0001f600"}', "[1,2]", '"x\\"y"', "12.5e+3", "true"]
    data = ("\ufeff \r\n" + " \n".join(values) + "\n").encode("utf-8")
    r = R.Stream(_chunks(data, size), "f")
    got = []
    while r.skip_ws():
        start = r.tell()
        h = hashlib.sha256()
        r.sinks.append(h)
        v, text = r.decode("a value")
        end = r.tell()
        r.sinks.remove(h)
        got.append((text, data[start:end].decode("utf-8"), h.hexdigest() == hashlib.sha256(data[start:end]).hexdigest()))
    assert [g[0] for g in got] == values and all(g[0] == g[1] and g[2] for g in got)
    assert r.bom and r.file_bytes == len(data) and r.file_sha256.hexdigest() == hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("number", ["1.5", "1e5", "1e+5", "-12.25E-3", "1234567890123", "0.000001", "-0"])
def test_a_number_split_where_the_text_read_so_far_ends_is_never_cut_short(number):
    data = f"{number} {number}\n{number}".encode()
    for size in range(1, len(number) + 2):
        r = R.Stream(_chunks(data, size), "f")
        seen = []
        while r.skip_ws():
            seen.append(str(r.decode("a value")[0]))
        assert seen == [number] * 3, size


def test_a_long_bare_number_is_decoded_a_bounded_number_of_times_and_the_value_limit_applies(monkeypatch):
    digits = "7" * 300_000
    r = R.Stream(_chunks((digits + " 1").encode(), 1000), "f")
    calls = [0]
    real = r.json.raw_decode

    class Counting:
        def raw_decode(self, s, idx=0):
            calls[0] += 1
            return real(s, idx)
    r.json = Counting()
    assert r.skip_ws() and str(r.decode("value 1")[0]) == digits
    assert calls[0] <= 12           # the text read doubles between two tries: not one try per chunk of 1,000
    monkeypatch.setattr(activity_json, "MAX_VALUE_BYTES", 10_000)
    r = R.Stream(_chunks((digits + " 1").encode(), 1000), "f")
    r.skip_ws()
    with pytest.raises(R.ReadError, match="more than 10,000 characters"):
        r.decode("value 1")
    assert len(r.buf) < 40_000


def test_white_space_is_dropped_as_it_is_passed():
    data = b"[" + b" " * 200_000 + b'{"event":"open"}' + b"\r\n" * 100_000 + b"]" + b"\n" * 200_000
    r = R.Stream(_chunks(data, 4096), "f")
    longest = [0]
    more = r.more

    def watching():
        out = more()
        longest[0] = max(longest[0], len(r.buf))
        return out
    r.more = watching
    sink = _Sink()
    p = I._Parser(r, 1, sink, "f", None, None, None, []).run()
    assert p.ordinal == 1 and len(sink.rows) == 1
    assert longest[0] <= 3 * 4096
    assert p.batches[0]["byte_length"] == len(data) - 200_000 and p.batches[0]["wire_format"] is False


def test_skip_value_passes_a_value_by_its_brackets_and_strings():
    tricky = '{"a":"]}\\"[{","b":[{"c":"\\\\"}],"d":"\\\\\\""}'
    data = (tricky + "[1]").encode()
    for size in (1, 2, 3, 1000):
        r = R.Stream(_chunks(data, size), "f")
        r.skip_ws()
        r.skip_value("value 1")
        assert r.tell() == len(tricky), size
        assert r.decode("value 2")[0] == ["1"]
    r = R.Stream(_chunks(b'{"a":[1,2', 4), "f")
    r.skip_ws()
    with pytest.raises(R.ReadError, match="the file ends inside it"):
        r.skip_value("value 1")


def test_stored_gives_canonical_json_or_the_reason_a_record_cannot_be_stored():
    v = R.loads('{"b":1.50,"a":"x\\u0001","n":-0,"big":123456789012345678901234567890,"z":[true,null]}')
    assert R.stored(v) == ('{"a":"x\\u0001","b":1.50,"big":123456789012345678901234567890,"n":-0,"z":[true,null]}',
                           None)
    assert R.stored(R.loads('{"a":1,"a":2}')) == (None, "a key given twice")
    assert R.stored(R.loads('{"a":{"b":[{"c":1,"c":1}]}}')) == (None, "a key given twice")
    assert R.stored(R.loads('{"a":"\\ud800"}')) == (None, "a string with an unpaired surrogate escape")
    assert R.stored(R.loads('{"\\udfff":1}')) == (None, "a key with an unpaired surrogate escape")
    assert R.stored(R.loads('{"a":1e400}')) == (None, "a number outside the range of a double")
    assert R.stored(R.loads('{"a":-1E999}')) == (None, "a number outside the range of a double")
    assert R.stored(R.loads('{"a":' + "9" * 5000 + "}")) == (None, "a number outside the range of a double")
    assert R.stored(R.loads('{"a":1e308,"b":' + "9" * 300 + "}"))[1] is None
    assert R.stored(R.loads('{"a":' + _deep(R.MAX_DEPTH - 1) + "}"))[1] is None
    assert R.stored(R.loads('{"a":' + _deep(R.MAX_DEPTH) + "}")) == (None, R.TOO_DEEP)
    with pytest.raises(ValueError):
        R.loads('{"a":NaN}')
    assert R.spaced('{"a": 1}') and R.spaced('{"a":1,\n"b":2}') and not R.spaced('{"a b":"c\\" d","e":[1,2]}')


# ----- the parser over it ------------------------------------------------------------------------------------------

def test_an_event_nested_too_deeply_is_one_rejected_record_with_its_pointer():
    deep = '{"event":"open","custom":' + _deep(100_000) + "}"
    body = "[" + json.dumps(EVENT) + "," + deep + "," + json.dumps(dict(EVENT, sg_event_id="e3")) + "]\r\n"
    for size in (1 << 20, 4096):
        p, sink = _parse(body.encode(), size)
        assert p.form == "raw-body" and [r[2] for r in sink.rows] == ["#1/0", "#1/2"]
        assert p.rejects == [[1, 1, "#1/1", R.TOO_DEEP]]
        b = p.batches[0]
        assert (b["events"], b["events_rejected"], b["byte_length"]) == (2, 1, len(body))
        assert b["body_sha256"] == hashlib.sha256(body.encode()).hexdigest()
    # between 200 levels and what the decoder reads: decoded, and rejected for its depth
    shallow = '{"event":"open","custom":' + _deep(300) + "}"
    p, sink = _parse(("[" + shallow + "]").encode())
    assert p.rejects == [[1, 1, "#1/0", R.TOO_DEEP]] and not sink.rows
    # events saved without their bodies: the value is rejected and the next ones are read
    p, sink = _parse((json.dumps(EVENT) + "\n" + deep + "\n" + json.dumps(EVENT) + "\n").encode())
    assert p.form == "events-only" and p.rejects == [[1, 1, "#2", R.TOO_DEEP]] and len(sink.rows) == 2


def test_a_deep_event_in_a_logged_post_does_not_hide_its_other_events_or_its_signature():
    from tests import sg_webhook_sign as SG
    d = SG.private_key("reader test key")
    key = {"sha256": "k" * 64, "key": I.S.load_public_key(SG.public_key_b64(d)), "webhook_id": None, "source": "test"}
    deep = '{"event":"open","sg_event_id":"deep","custom":' + _deep(50_000) + "}"
    body = ("[" + json.dumps(EVENT, separators=(",", ":")) + ",\r\n" + deep + "]\r\n").encode()
    post = {"headers": {"X-Twilio-Email-Event-Webhook-Signature": SG.sign(d, "1791244830", body),
                        "X-Twilio-Email-Event-Webhook-Timestamp": "1791244830"}, "body": body.decode()}
    sink = _Sink()
    p = I.parse(iter([json.dumps(post).encode() + b"\n"]), 1, sink, "f", None, None, key, [])
    b = p.batches[0]
    assert b["signature_state"] == "valid" and (b["events"], b["events_rejected"]) == (1, 1)
    assert p.rejects == [[1, 1, "#1/body/1", R.TOO_DEEP]] and [r[2] for r in sink.rows] == ["#1/body/0"]
    # a logged POST that is itself nested too deeply is a batch without events; the next POST is read
    outer = '{"body":"[]","headers":' + _deep(100_000) + "}"
    p = I.parse(iter([(outer + "\n" + json.dumps(post) + "\n").encode()]), 1, _Sink(), "f", None, None, key, [])
    assert [x["signature_state"] for x in p.batches] == ["not checkable", "valid"]
    assert p.rejects[0][2] == "#1" and "not a logged POST" in p.rejects[0][3] \
        and "nested too deeply to read" in p.rejects[0][3]


def test_an_event_larger_than_the_staging_line_is_a_rejected_record(monkeypatch):
    monkeypatch.setattr(R, "MAX_EVENT_BYTES", 200)
    big = dict(EVENT, note="\u0001" * 60)       # 60 characters as written, 360 bytes in canonical JSON
    p, sink = _parse(json.dumps([EVENT, big]).encode())
    assert [r[2] for r in sink.rows] == ["#1/0"]
    assert p.rejects == [[1, 1, "#1/1", "larger than 200 bytes in canonical JSON"]]


def test_the_three_forms_and_their_pointers():
    e2 = dict(EVENT, sg_event_id="e2")
    p, sink = _parse(b"[" + json.dumps(EVENT).encode() + b"]\r\n\n[" + json.dumps(e2).encode() + b",{}]")
    assert p.form == "raw-body" and [r[1:4] for r in sink.rows] == [(1, "#1/0", 0), (2, "#2/0", 0)]
    assert p.rejects == [[1, 2, "#2/1", "an object without 'event' or 'sg_event_id'"]]
    posts = [{"body": json.dumps([EVENT, e2])}, {"body": json.dumps([e2])}]
    for text in ("\n".join(json.dumps(x) for x in posts), json.dumps(posts), "".join(json.dumps(x) for x in posts)):
        p, sink = _parse(text.encode())
        assert p.form == "batch-log" and [r[2] for r in sink.rows] == ["#1/body/0", "#1/body/1", "#2/body/0"]
        assert [(b["byte_start"], b["byte_length"]) for b in p.batches] == \
            [(text.index('{"body"'), len(json.dumps(posts[0]))), (text.rindex('{"body"'), len(json.dumps(posts[1])))]
        assert all(b["value_sha256"] == hashlib.sha256(json.dumps(x).encode()).hexdigest()
                   for b, x in zip(p.batches, posts))
    p, sink = _parse((json.dumps(EVENT) + json.dumps(e2) + " 5 [1] " + json.dumps(e2)).encode())
    assert p.form == "events-only" and [r[1:4] for r in sink.rows] == [(1, "#1", 0), (1, "#2", 1), (1, "#5", 4)]
    assert [r[2:] for r in p.rejects] == [["#3", "a JSON number, not an event object"],
                                         ["#4", "a JSON array, not an event object"]]
    assert len(p.batches) == 1 and p.batches[0]["events_rejected"] == 2


def test_values_that_are_no_batch_before_the_first_batch_and_a_body_that_is_no_array_of_events():
    body = json.dumps([EVENT], separators=(",", ":")).encode() + b"\r\n"
    lead = b'{"ping":true}\n"health"\n[1,2]\n[]\n'
    p, sink = _parse(lead + body + b'{"note":"open"}\n' + b'[{"event":"open"},7]')
    assert p.form == "raw-body" and len(p.batches) == 7
    assert [b["events"] for b in p.batches] == [0, 0, 0, 0, 1, 0, 0]
    assert [b["signature_state"] for b in p.batches].count("not checkable") == 7      # no headers were kept
    assert [r[2] for r in p.rejects] == ["#1", "#2", "#3", "#4", "#6", "#7"]
    assert "a JSON object" in p.rejects[0][3] and "a JSON string" in p.rejects[1][3]
    assert "its first element is a JSON number" in p.rejects[2][3] and "an empty JSON array" in p.rejects[3][3]
    assert "element 1 is a JSON number" in p.rejects[5][3]
    # an event object that stands for itself between POST bodies is another form: the file is refused
    with pytest.raises(IntakeError, match=r"value 6 \(line 6\) is an event object without its POST body"):
        _parse(lead + body + b'{"event":"open"}\n' + b'[{"event":"open"},7]')
    assert [r[2] for r in sink.rows] == ["#5/0"] and p.ordinal == 1      # the event before the 7 is taken back
    assert p.batches[4]["wire_format"] is True and p.batches[4]["byte_start"] == len(lead)
    with pytest.raises(IntakeError, match="in its first 21 value"):
        _parse(b"\n".join(b'{"ping":%d}' % i for i in range(21)) + b"\n" + body)
    p, _ = _parse(b"\n".join(b'{"ping":%d}' % i for i in range(20)) + b"\n" + body)
    assert len(p.batches) == 21 and p.batches[20]["events"] == 1


def test_a_body_is_the_array_and_the_cr_lf_directly_after_it():
    one = json.dumps([EVENT], separators=(",", ":")).encode()
    for sep, wire in ((b"\r\n", True), (b"\r\n\n", True), (b"\r\n\r\n", True), (b"\n", False), (b"", False),
                      (b" \r\n", False)):
        p, _ = _parse(one + sep + one + sep)
        assert [b["byte_length"] for b in p.batches] == [len(one) + (2 if sep.startswith(b"\r\n") else 0)] * 2, sep
        assert [b["wire_format"] for b in p.batches] == [wire, wire], sep
    spaced = json.dumps([EVENT, EVENT]).encode() + b"\r\n"      # ', ' and ': ' as json.dumps writes them
    assert _parse(spaced)[0].batches[0]["wire_format"] is False
    two = b"[" + one[1:-1] + b",\r\n" + one[1:-1] + b"]\r\n"
    assert _parse(two)[0].batches[0]["wire_format"] is True
    assert _parse(two.replace(b",\r\n", b",\n"))[0].batches[0]["wire_format"] is False
    unsorted = b'[{"event":"open","email":"user1@harbor.example"}]\r\n'
    b = _parse(unsorted)[0].batches[0]
    assert b["wire_format"] is True and b["sorted_keys"] is False


def test_a_logged_post_body_with_bytes_before_the_array_is_not_in_the_signed_form():
    one = json.dumps([EVENT], separators=(",", ":")) + "\r\n"
    for body, wire in ((one, True), ("\r\n" + one, False), (" " + one, False), ("\ufeff" + one, False),
                       (one + "\n", False), (one[:-2], False)):
        p, sink = _parse(json.dumps({"body": body}).encode())
        assert p.batches[0]["wire_format"] is wire and len(sink.rows) == 1, repr(body)
    import base64
    p, _ = _parse(json.dumps({"body_b64": base64.b64encode(b"\xef\xbb\xbf" + one.encode()).decode()}).encode())
    assert p.batches[0]["wire_format"] is False and p.batches[0]["events"] == 1


def test_logged_posts_that_cannot_be_read_as_a_body_of_events():
    ok = json.dumps([EVENT])
    posts = [{"body": "ping"}, {"body": "{}"}, {"body": ok + " x"}, {"body_b64": "@@"}, {"body": ok, "body_b64": "W10="},
             {"body": 5}, {"body": "[1]"}, {"body": ""}, {"body": [EVENT, dict(EVENT, sg_event_id="p2")]},
             {"body": "\ud800"}, {"body": ok}]
    text = "\n".join(json.dumps(x) for x in posts) + '\n{"body":"[]","body":"[]"}\n{"x":1}\n'
    p, sink = _parse(text.encode())
    assert [b["events"] for b in p.batches] == [0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0]
    assert [r[2] for r in p.rejects] == ["#1/body", "#2/body", "#3/body", "#4/body", "#5/body", "#6/body", "#7/body",
                                         "#8/body", "#10/body", "#12", "#13"]
    why = [r[3] for r in p.rejects]
    assert "its body is not valid JSON" in why[0] and "its body is a JSON object" in why[1]
    assert "text follows the array" in why[2] and "'body_b64' is not a string of standard base64" in why[3]
    assert "both 'body' and 'body_b64'" in why[4] and "'body' is a JSON number" in why[5]
    assert "element 0 is a JSON number" in why[6] and "its body is empty" in why[7]
    assert "unpaired surrogate" in why[8] and "gives 'body' twice" in why[9] and "not a logged POST" in why[10]
    assert p.batches[8]["signature_reason"].startswith("the logged POST holds no headers")
    assert all(b["signature_state"] == "not checkable" for b in p.batches)
    assert [r[2] for r in sink.rows] == ["#9/body/0", "#9/body/1", "#11/body/0"]


def test_webhook_ids_of_logged_posts():
    ok = json.dumps([EVENT])
    text = "\n".join(json.dumps(x) for x in [{"body": ok, "webhook_id": "wh-1"}, {"body": ok},
                                             {"body": ok, "webhook_id": 5}, {"body": ok, "webhook_id": "a\nb"}])
    p, _ = _parse(text.encode())
    assert [b["webhook_id"] for b in p.batches] == ["wh-1", None, None, None] and p.unreadable_webhook_ids == 2
    p, _ = _parse(text.splitlines()[1].encode() + b"\n" + text.splitlines()[0].encode(), webhook_id="wh-1")
    assert [b["webhook_id"] for b in p.batches] == ["wh-1", "wh-1"]
    with pytest.raises(IntakeError, match="logged POST 1 names another webhook than --webhook-id"):
        _parse(text.encode(), webhook_id="wh-2")


# ----- request headers ---------------------------------------------------------------------------------------------

def test_header_blocks_of_a_headers_file():
    text = ("POST /hook HTTP/1.1\r\nHost: endpoint.example\r\nX-Twilio-Email-Event-Webhook-Signature:  SIG1 \r\n"
            "x-twilio-email-event-webhook-timestamp: 1791244830\r\nAuthorization: Bearer TOKEN\r\n"
            "Content-Type: application/json\r\n\r\n\r\n"
            '{"X-Twilio-Email-Event-Webhook-Signature": "SIG2", "User-Agent": "SendGrid Event API"}\n\n'
            "Content-Type: text/plain\n folded\n")
    blocks = R.header_blocks(text.encode(), "h")
    assert len(blocks) == 3
    assert blocks[0]["kept"] == {R.SIGNATURE: "SIG1", R.TIMESTAMP: "1791244830", "content-type": "application/json"}
    assert blocks[0]["names"] == ["Host", "X-Twilio-Email-Event-Webhook-Signature",
                                  "x-twilio-email-event-webhook-timestamp", "Authorization", "Content-Type"]
    assert blocks[0]["authorization"] and blocks[0]["total"] == 5 and blocks[0]["problem"] is None
    assert blocks[1]["kept"] == {R.SIGNATURE: "SIG2", "user-agent": "SendGrid Event API"}
    assert blocks[2]["kept"] == {"content-type": "text/plain folded"} and not blocks[2]["authorization"]
    assert R.header_blocks(b"", "h") == [] and R.header_blocks(b"\xef\xbb\xbf\r\n", "h") == []
    with pytest.raises(R.ReadError, match="line 1 is a status line .* holds response headers"):
        R.header_blocks(b"HTTP/1.1 200 OK\r\nDate: x\r\n", "h")
    with pytest.raises(R.ReadError, match=r"line 2 is not a header line") as e:
        R.header_blocks(b"Host: a\r\nBearer SECRET-VALUE\r\n", "h")
    assert "SECRET-VALUE" not in str(e.value)
    with pytest.raises(R.ReadError, match="is not a JSON object"):
        R.header_blocks(b'{"a": ', "h")
    with pytest.raises(R.ReadError, match="not valid UTF-8"):
        R.header_blocks(b"Host: \xff\r\n", "h")
    with pytest.raises(R.ReadError, match="UTF-16"):
        R.header_blocks("Host: a".encode("utf-16"), "h")


def test_a_kept_header_given_twice_with_two_values_is_a_problem_in_every_form():
    sig, ts = R.NAMES[R.SIGNATURE], R.NAMES[R.TIMESTAMP]
    twice = R.header_blocks(f"{sig}: A\r\n{sig.lower()}: B\r\n{ts}: 1\r\n".encode(), "h")[0]
    assert twice["problem"] == f"the {sig} header is given twice with different values"
    same = R.header_blocks(f"{sig}: A\r\n{sig.lower()}: A \r\n{ts}: 1\r\nX-Other: 1\r\nX-Other: 2\r\n".encode(), "h")[0]
    assert same["problem"] is None and same["kept"][R.SIGNATURE] == "A" and same["total"] == 5
    as_json = R.header_blocks(('{"%s": "A", "%s": "B", "%s": "1"}' % (sig, sig, ts)).encode(), "h")[0]
    assert as_json["problem"] == f"the {sig} header is given twice with different values"
    logged = R.headers_of(R.loads('{"%s": "1", "%s": "2", "x": "1", "x": "2"}' % (ts, ts)))
    assert logged["problem"] == f"the {ts} header is given twice with different values" and logged["total"] == 4
    pairs = R.headers_of(R.loads('[["%s", "A"], ["%s", "A"], ["Cookie", "c=SECRET"]]' % (sig, sig.upper())))
    assert pairs["problem"] is None and pairs["names"][2] == "Cookie" and "SECRET" not in json.dumps(pairs)
    assert R.headers_of(None) is None
    assert "neither an object" in R.headers_of("x")["problem"] and "neither an object" in R.headers_of([["a"]])["problem"]
    assert R.headers_of(R.loads('{"%s": 5}' % sig))["problem"] == f"the value of the {sig} header is not text"
    long = R.headers_of({sig: "A" * (R.MAX_HEADER_VALUE + 1), "User-Agent": "u" * 500})
    assert "longer than 1,024 characters" in long["problem"] and len(long["kept"]["user-agent"]) == 200


def test_header_names_beyond_the_cap_are_counted_and_authorization_among_them_is_flagged():
    pairs = [[f"X-H-{i}", "v"] for i in range(R.MAX_HEADER_NAMES + 10)] + [["AUTHORIZATION", "Bearer T"],
                                                                        [R.NAMES[R.SIGNATURE], "SIG"]]
    b = R.headers_of(pairs)
    assert len(b["names"]) == R.MAX_HEADER_NAMES and b["total"] == R.MAX_HEADER_NAMES + 12
    assert b["authorization"] and "AUTHORIZATION" not in b["names"] and b["kept"] == {R.SIGNATURE: "SIG"}


def test_header_blocks_pair_with_the_bodies_one_to_one():
    one = json.dumps([EVENT], separators=(",", ":")).encode() + b"\r\n"
    blocks = R.header_blocks(b"Host: a\r\n\r\nHost: b\r\n", "h")
    assert len(_parse(one + one, blocks=blocks)[0].batches) == 2
    with pytest.raises(IntakeError, match="holds 2 header block.s. and the file 1 POST bodies"):
        _parse(one, blocks=blocks)
    with pytest.raises(IntakeError, match="this file holds logged POSTs, each with its own 'headers'"):
        _parse(json.dumps({"body": one.decode()}).encode(), blocks=blocks)
    with pytest.raises(IntakeError, match="this file holds events without their bodies"):
        _parse(json.dumps(EVENT).encode(), blocks=blocks)
