"""Event Webhook: what 'verify' notices, what the reports show and withhold, and the cases the reviews of the pack
found (bodies followed by line breaks, repeated headers, probes, text given at intake).

Fixtures: as in tests/test_valkyrie_ir_webhook.py, the events are built from the field lists of SendGrid's Event
Webhook reference with invented values and signed with test keys; none is a capture.
"""

import base64
import csv
import gzip
import json
from pathlib import Path

import duckdb

from tests import sg_webhook_sign as SG
from tests.test_valkyrie_ir_webhook import (K1, K2, OK, T0, WH, _case, _entries, _intake, _keyfile, _report, _rows,
                                            _snapshot, _states, _w, ev, signed)
from valkyrie_ir.cli import main

SIG, TS = "X-Twilio-Email-Event-Webhook-Signature", "X-Twilio-Email-Event-Webhook-Timestamp"
RCPT = "user1@harbor.example"


def _db(root: Path):
    return duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"))


def _change(root: Path, sql: str, params=None) -> None:
    con = _db(root)
    try:
        con.execute(sql, params or [])
    finally:
        con.close()


def _problems(root: Path, capsys) -> str:
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    out = capsys.readouterr()
    return out.out + out.err


def _shareable(root: Path) -> tuple[str, dict, Path]:
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    md = sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text()
    js = json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text())
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-shareable-*"))[-1]
    return md, js, res


def _two_batches(root: Path) -> None:
    """Evidence 1: a valid and an invalid raw body with their headers and the key of the first."""
    e = root / "evidence"
    b1, s1, t1 = signed([ev(1), ev(2)], K1)
    b2, s2, t2 = signed([ev(3), ev(4, "delivered")], K2, str(T0 + 40))
    _w(e / "posts.json", b1 + b2)
    _w(e / "posts.headers.txt", SG.headers_block(s1, t1) + "\r\n" + SG.headers_block(s2, t2))
    _keyfile(e, K1)
    assert _intake(root, e / "posts.json", "--public-key-file", str(e / "key.txt"), "--webhook-id", WH) == 1


# ----- verify ------------------------------------------------------------------------------------------------------

def test_verify_notices_a_changed_batch_row(tmp_path, capsys):
    root = _case(tmp_path)
    _two_batches(root)
    assert main(["verify", str(root)]) == 0
    changes = [
        ("signature_state = 'not checkable', signature_reason = 'x' WHERE batch_index = 2", "signature_state"),
        ("signature_state = 'invalid' WHERE batch_index = 1", "signature_state"),
        ("webhook_id = 'another' WHERE batch_index = 1", "webhook_id"),
        ("key_sha256 = repeat('0', 64) WHERE batch_index = 1", "key_sha256"),
        ("signed_utc = signed_utc + INTERVAL 1 DAY WHERE batch_index = 1", "signed_utc"),
        ("ts_header = NULL WHERE batch_index = 1", "ts_header"),
        ("wire_format = false WHERE batch_index = 2", "wire_format"),
        ("header_names = ['Host'] WHERE batch_index = 2", "header_names"),
        ("keys_tried = [] WHERE batch_index = 2", "keys_tried"),
        ("body_sha256 = repeat('a', 64) WHERE batch_index = 2", "body_sha256"),
        ("had_authorization = true WHERE batch_index = 1", "had_authorization"),
    ]
    db = root / "analysis" / "valkyrie" / "evidence.duckdb"
    saved = db.read_bytes()
    for change, column in changes:
        _change(root, f"UPDATE sg_webhook_batch SET {change}")
        text = _problems(root, capsys)
        if column == "signature_state":   # the manifest's counts per state already disagree
            assert "batches per signature state differ from the manifest" in text, change
        elif column == "webhook_id":
            assert "the webhooks of the store's Event Webhook batches differ from the manifest" in text
        else:
            assert f"whose stored {column} differs from what the file and the files read with it give now" in text, \
                change
        db.write_bytes(saved)
    assert main(["verify", str(root)]) == 0
    # two states swapped: the counts per state agree with the manifest, the batches do not agree with the file
    _change(root, "UPDATE sg_webhook_batch SET signature_state = CASE batch_index WHEN 1 THEN 'invalid' ELSE 'valid' "
                  "END")
    assert "2 Event Webhook batch(es) whose stored signature_state differs" in _problems(root, capsys)
    db.write_bytes(saved)
    # the report refuses a store whose batches per state differ from the manifest
    _change(root, "UPDATE sg_webhook_batch SET signature_state = 'valid' WHERE batch_index = 2")
    assert main(["sendgrid", "report", str(root)]) == 3


def test_verify_notices_changed_events_and_rejected_records(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    _w(e / "events.jsonl", "\n".join(json.dumps(x) for x in [ev(1), ev(2), {"x": 1}, ev(3)]) + "\n")
    assert _intake(root, e / "events.jsonl") == 1
    assert main(["verify", str(root)]) == 0
    # a stored field changed alone
    _change(root, "UPDATE sg_webhook_event SET email = 'other@harbor.example' WHERE ordinal = 1")
    assert "the stored email differs from the value read from their record" in _problems(root, capsys)
    # an event rewritten consistently: record, hash and fields agree with each other, not with the file
    new = json.dumps(dict(ev(1), email="other@harbor.example"), sort_keys=True, separators=(",", ":"))
    _change(root, "UPDATE sg_webhook_event SET raw = CAST(? AS JSON), row_sha256 = sha256(?) WHERE ordinal = 1",
            [new, new])
    text = _problems(root, capsys)
    assert "1 Event Webhook batch(es) whose stored events differ in number, order, place or SHA-256" in text
    assert "row hash" not in text and "stored email" not in text
    old = json.dumps(ev(1), sort_keys=True, separators=(",", ":"))
    _change(root, "UPDATE sg_webhook_event SET raw = CAST(? AS JSON), row_sha256 = sha256(?), "
                  "email = 'user1@harbor.example' WHERE ordinal = 1", [old, old])
    assert main(["verify", str(root)]) == 0
    _change(root, "UPDATE sg_webhook_event SET json_pointer = '#9' WHERE ordinal = 2")
    assert "whose stored events differ in number, order, place" in _problems(root, capsys)
    _change(root, "UPDATE sg_webhook_event SET json_pointer = '#2' WHERE ordinal = 2")
    _change(root, "UPDATE sg_webhook_reject SET reason = 'changed'")
    assert "the stored rejected Event Webhook records differ from what the file gives now" in _problems(root, capsys)
    _change(root, "DELETE FROM sg_webhook_reject")
    assert "store has 0 Event Webhook rejected records, manifest says 1" in _problems(root, capsys)


def test_verify_reports_a_damaged_gzip_file_and_changed_header_and_key_files_as_problems(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    body, sig, ts = signed([ev(i) for i in range(1, 400)], K1, str(T0 + 600))
    e.mkdir(exist_ok=True)
    with gzip.open(e / "b.json.gz", "wb") as f:
        f.write(body)
    (e / "b.json.gz").chmod(0o444)
    _w(e / "b.headers.txt", SG.headers_block(sig, ts))
    _keyfile(e, K1)
    assert _intake(root, e / "b.json.gz", "--public-key-file", str(e / "key.txt")) == 0
    assert main(["verify", str(root)]) == 0
    data = (e / "b.json.gz").read_bytes()
    (e / "b.json.gz").chmod(0o644)
    (e / "b.json.gz").write_bytes(data[:len(data) // 2])
    text = _problems(root, capsys)
    assert "cannot be read again" in text and "damaged or truncated" in text
    (e / "b.json.gz").write_bytes(data)
    assert main(["verify", str(root)]) == 0
    (e / "b.headers.txt").chmod(0o644)
    (e / "b.headers.txt").write_text(SG.headers_block(sig, str(int(ts) + 1)))
    text = _problems(root, capsys)
    assert "the file read with it (evidence/b.headers.txt) has changed" in text
    (e / "b.headers.txt").write_text(SG.headers_block(sig, ts))
    (e / "key.txt").chmod(0o644)
    (e / "key.txt").unlink()
    assert "the file read with it (evidence/key.txt) is missing" in _problems(root, capsys)


def test_a_key_taken_in_later_does_not_change_what_verify_expects(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    assert _snapshot(root, "s1", K2, label="S1") in OK                    # the settings with another key
    body, sig, ts = signed([ev(1)], K1)
    _w(e / "b.json", body)
    _w(e / "b.headers.txt", SG.headers_block(sig, ts))
    assert _intake(root, e / "b.json", "--webhook-id", WH) == 1
    (first,) = _rows(root, "SELECT signature_state, keys_tried FROM sg_webhook_batch")
    assert first[0] == "invalid" and len(first[1]) == 1
    # a later file under the same snapshot label holds the key that signed the batch
    assert _snapshot(root, "s1-later", K1, label="S1", collected="2026-10-06T12:30:00Z") in OK
    assert main(["verify", str(root)]) == 0
    md, js = _report(root)
    assert js["webhook"]["states"] == {"valid": 1} and js["webhook"]["checked_at_report"] == 1
    assert _states(root, 2) == [(1, "invalid")]
    assert main(["verify", str(root)]) == 0


# ----- bodies, headers and probes, end to end ----------------------------------------------------------------------

def test_bodies_appended_with_a_line_break_between_them_verify(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    b1, s1, t1 = signed([ev(1), ev(2)], K1)
    b2, s2, t2 = signed([ev(3)], K1, str(T0 + 60))
    _w(e / "posts.json", b" " * 5000 + b1 + b"\n" + b2 + b"\n\n")
    _w(e / "posts.headers.txt", SG.headers_block(s1, t1) + "\r\n" + SG.headers_block(s2, t2))
    _keyfile(e, K1)
    assert _intake(root, e / "posts.json", "--public-key-file", str(e / "key.txt")) == 0
    assert _states(root, 1) == [(1, "valid"), (2, "valid")]
    assert _rows(root, "SELECT byte_start, byte_length FROM sg_webhook_batch ORDER BY 1") == \
        [(5000, len(b1)), (5000 + len(b1) + 1, len(b2))]
    assert main(["verify", str(root)]) == 0


def test_a_signature_header_given_twice_is_not_checkable_and_a_probe_does_not_refuse_the_file(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    body, sig, ts = signed([ev(1), ev(2)], K1)
    forged = SG.sign(K2, ts, body)
    posts = [
        {"headers": [[SIG, forged], [SIG, sig], [TS, ts]], "body": body.decode()},          # two signatures
        {"headers": {SIG: sig, TS: ts, "X-A": "1"}, "body_b64": base64.b64encode(body).decode()},
        {"headers": {SIG: sig, TS: ts}, "body": "ping"},                                    # a probe
        {"body": body.decode()},                                                            # no headers
        {"headers": {SIG: sig, TS: "\u0661\u0667\u0669\u0661\u0662\u0664\u0664\u0668\u0663\u0660"},
         "body": body.decode()},                                                            # digits that are not ASCII
    ]
    _w(e / "log.jsonl", "\n".join(json.dumps(x) for x in posts) + "\n")
    _keyfile(e, K1)
    assert _intake(root, e / "log.jsonl", "--public-key-file", str(e / "key.txt")) == 1
    rows = _rows(root, "SELECT signature_state, signature_reason, events, signed_utc FROM sg_webhook_batch "
                       "ORDER BY batch_index")
    assert [r[0] for r in rows] == ["not checkable", "valid", "not checkable", "not checkable", "invalid"]
    assert rows[0][1] == f"the {SIG} header is given twice with different values"
    assert "not one JSON array of event objects" in rows[2][1] and rows[2][2] == 0
    assert rows[3][1].startswith("the logged POST holds no headers") and "NAME.headers.txt" not in rows[3][1]
    assert rows[4][3] is None and rows[1][3] is not None
    assert _rows(root, "SELECT json_pointer FROM sg_webhook_reject") == [("#3/body",)]
    md, js = _report(root)
    assert js["webhook"]["batches_without_events"] == 1 and js["webhook"]["events_kept"] == 2
    assert main(["verify", str(root)]) == 0


def test_records_that_cannot_be_stored_are_rejected_with_their_pointer_and_every_reason_is_listed(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    good = json.dumps(ev(1))
    lines = [good, '{"event":"open","n":1e400}', '{"event":"open","a":1,"a":2}', '{"event":"open","s":"\\udc00"}',
             '{"event":"open","n":' + "9" * 5000 + "}", '{"event":"open","d":' + "[" * 600 + "]" * 600 + "}",
             '{"event":"open","d":' + "[" * 60000 + "]" * 60000 + "}", "{}", "7", json.dumps(ev(2))]
    _w(e / "events.jsonl", "\n".join(lines) + "\n")
    assert _intake(root, e / "events.jsonl") == 1
    capsys.readouterr()
    rej = _rows(root, "SELECT json_pointer, reason FROM sg_webhook_reject ORDER BY json_pointer")
    assert [r[0] for r in rej] == ["#2", "#3", "#4", "#5", "#6", "#7", "#8", "#9"]
    assert _rows(root, "SELECT json_pointer FROM sg_webhook_event ORDER BY ordinal") == [("#1",), ("#10",)]
    md, js = _report(root)
    line = next(x for x in md.splitlines() if "record(s) could not be stored and are in no count" in x)
    for reason in ("2 a number outside the range of a double", "2 nested deeper than 200 levels",
                   "1 a key given twice", "1 a string with an unpaired surrogate escape",
                   "1 an object without 'event' or 'sg_event_id'", "1 a JSON number, not an event object"):
        assert reason in line
    assert "Infinity" not in (root / "analysis" / "valkyrie" / "evidence.duckdb").read_bytes().decode("latin-1")
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]
    with open(res / "webhook_rejected_records.csv", newline="") as f:
        assert [r["json_pointer"] for r in csv.DictReader(f)] == [r[0] for r in rej]
    sh, sjs, sres = _shareable(root)
    assert "Event Webhook: 8 record(s) could not be stored and are in no count" in sh
    assert sjs["webhook"]["rejected_total"] == 8
    assert main(["verify", str(root)]) == 0


def test_signing_times_before_an_event_or_long_after_it_are_noted(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    early = signed([ev(1, t=T0 + 100)], K1, str(T0 + 50))
    late = signed([ev(2, t=T0)], K1, str(T0 + 26 * 3600))
    _w(e / "posts.json", early[0] + late[0])
    _w(e / "posts.headers.txt", SG.headers_block(early[1], early[2]) + "\n" + SG.headers_block(late[1], late[2]))
    _keyfile(e, K1)
    assert _intake(root, e / "posts.json", "--public-key-file", str(e / "key.txt")) == 0
    assert "1 batch(es) signed before one of their events and 1 signed more than 25 hours after one" in \
        capsys.readouterr().err
    entry = _entries(root)[0]
    assert entry["signed_before_an_event"] == 1 and entry["signed_over_25h_after_an_event"] == 1
    md, js = _report(root)
    assert "1 batch(es) were signed before one of their events and 1 more than 25 hours after one" in md


# ----- what the reports show ---------------------------------------------------------------------------------------

def test_the_settings_a_webhook_is_compared_with_and_types_it_does_not_send(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    assert _snapshot(root, "snap", K1, label="snap-A") in OK      # deferred, group_* and account_status_change off
    body, sig, ts = signed([ev(1), ev(1, "delivered"), ev(2, "deferred"), ev(3, "open")], K1)
    _w(e / "b.json", body)
    _w(e / "b.headers.txt", SG.headers_block(sig, ts))
    assert _intake(root, e / "b.json", "--webhook-id", WH) == 0
    md, js = _report(root)
    types = {r["event"]: r for r in js["webhook"]["event_types"]}
    assert types["processed"]["configured"] == "set to send in snapshot snap-A"
    assert types["deferred"]["settings_conflict"] and "not set to send in snapshot snap-A, yet the batches hold" \
        in types["deferred"]["configured"]
    assert types["group_unsubscribe"]["not_sent"] and types["group_unsubscribe"]["events"] == 0
    assert types["bounce"]["configured"] == "set to send in snapshot snap-A; no event of this type in the batches"
    assert js["webhook"]["settings_conflicts"] == 1
    assert "1 event type(s) of a webhook have events in its batches although the snapshot" in md
    line = next(x for x in js["cannot_see"] if "nearest in time says a webhook" in x)
    assert "account_status_change, group_resubscribe, group_unsubscribe" in line
    assert "the full report lists them in its section 3" in line and "snap-A" not in line and WH not in line
    assert "Keys tried" not in md


def test_the_shareable_cannot_see_line_points_to_the_full_report(tmp_path, monkeypatch):
    root = _case(tmp_path)
    e = root / "evidence"
    assert _snapshot(root, "snap", K1, label="label-of-the-snapshot") in OK
    body, sig, ts = signed([ev(1), ev(2, "deferred"), ev(3, "Weird Name"), ev(4, timestamp="not a time")], K1)
    _w(e / "b.json", body)
    _w(e / "b.headers.txt", SG.headers_block(sig, ts, {"Authorization": "Bearer TOKEN-VALUE"}))
    assert _intake(root, e / "b.json", "--webhook-id", WH) == 1
    sh, sjs, res = _shareable(root)
    assert "the full report lists them in its section 3" in sh and "§3 lists them" not in sh
    every = sh + json.dumps(sjs) + "".join(p.read_text() for p in res.glob("*.csv"))
    key_sha = _entries(root)[1]["keys_available"][0]["sha256"]
    for secret in (WH, "label-of-the-snapshot", key_sha, key_sha[:16], "TOKEN-VALUE", sig, "weird name",
                   "harbor.example", "SendGrid Event API"):
        assert secret not in every, secret
    w = sjs["webhook"]
    assert w["states"] == {"valid": 1} and w["webhooks"] == 1 and w["settings_conflicts"] == 1
    assert w["events_without_usable_time"] == 1 and w["names_not_event_types"] == {"events": 1, "names": 1}
    assert [t["event"] for t in w["event_types"]] == ["deferred", "open", "processed", "(other values)"] or \
        {t["event"] for t in w["event_types"]} == {"deferred", "processed", "(other values)"}
    assert "Event Webhook: 1 event(s) have no usable timestamp" in sh
    assert "### Event Webhook batches" in sh and "### Event Webhook events per type" in sh
    with open(res / "webhook_batches.csv", newline="") as f:
        (row,) = list(csv.DictReader(f))
    assert row["events_without_usable_time"] == "1" and row["valid"] == "1" and row["events_rejected"] == "0"
    assert main(["verify", str(root)]) == 0


def test_text_given_at_intake_is_escaped_and_an_address_in_it_is_not_shown(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    body, sig, ts = signed([ev(1), ev(2), ev(2)], K1)
    posts = [
        {"webhook_id": "a|b `c` *d* [x](http://evil.example)", "headers": {SIG: sig, TS: ts}, "body": body.decode()},
        {"webhook_id": RCPT, "headers": {SIG: sig, TS: RCPT, "Content-Type": f"text/{RCPT}",
                                         "User-Agent": "agent of someone@elsewhere.example"},
         "body": SG.body([ev(5, sg_event_id=RCPT), ev(5, sg_event_id=RCPT),
                          ev(7, **{RCPT: 1, "user2 at harbor.example": 2})]).decode()},
    ]
    _w(e / "log.jsonl", "\n".join(json.dumps(x) for x in posts) + "\n")
    _keyfile(e, K1)
    assert _intake(root, e / "log.jsonl", "--public-key-file", str(e / "key.txt")) == 1
    md, js = _report(root)                       # the privacy gate does not refuse the report
    section = md[md.index("### Event Webhook batches"):md.index("## 4.")]
    assert "`a\\|b 'c' *d* [x](http://evil.example)`" in section
    for line in section.splitlines():
        if line.startswith("| "):
            assert line.count("|") - line.count("\\|") in (7, 11, 4), line
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]
    every = md + json.dumps(js["webhook"]) + "".join(p.read_text() for p in res.glob("webhook_*.csv"))
    assert RCPT not in every and "user2 at harbor.example" not in every and "someone@elsewhere.example" not in every
    assert "`<email>`" in section and "<email>" in (res / "webhook_batches.csv").read_text()
    assert {r["webhook"] for r in js["webhook"]["batch_rows"]} == {"a|b `c` *d* [x](http://evil.example)", "<email>"}
    assert any(x["key"] == "<email>" for x in js["webhook"]["extra_keys"])
    sh, sjs, sres = _shareable(root)
    assert RCPT not in sh + json.dumps(sjs)


def test_names_that_are_not_event_types_are_cut_and_the_rest_counted_in_one_row(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    events = [ev(i, f"made-up-{i % 30:02d}") for i in range(1, 91)] + [ev(100), ev(101, "x" * 300)]
    _w(e / "events.jsonl", "\n".join(json.dumps(x) for x in events) + "\n")
    assert _intake(root, e / "events.jsonl") == 0
    md, js = _report(root)
    w = js["webhook"]
    assert w["names_not_event_types"] == {"events": 91, "names": 31}
    rows = [r for r in w["event_types"] if r.get("not_an_event_type")]
    assert len(rows) == 21 and rows[-1]["event"] == "(other values): 11 more name(s)"
    assert sum(r["events"] for r in rows) == 91 and all(len(r["event"]) <= 40 for r in rows)
    assert "91 event(s) have a name that is not a SendGrid event type (31 name(s))" in md


def test_the_report_checks_logged_posts_again_one_at_a_time_and_says_when_it_cannot(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    posts = []
    for i in range(1, 4):
        body, sig, ts = signed([ev(i)], K1 if i != 2 else K2, str(T0 + 30 + i))
        posts.append({"webhook_id": WH, "headers": {SIG: sig, TS: ts},
                      **({"body": body.decode()} if i != 3 else {"body_b64": base64.b64encode(body).decode()})})
    _w(e / "log.json", json.dumps(posts))                 # a JSON array of logged POSTs
    assert _intake(root, e / "log.json") == 1
    assert _states(root, 1) == [(1, "not checked"), (2, "not checked"), (3, "not checked")]
    assert _snapshot(root, "snap", K1) in OK
    md, js = _report(root)
    rows = js["webhook"]["batch_rows"]
    assert [(r["signature_state"], r["checked"]) for r in rows] == [("valid", "report"), ("invalid", "report"),
                                                                    ("valid", "report")]
    assert "none of the 1 key(s) tried" in rows[1]["signature_reason"] and "(checked at report time)" in md
    assert main(["verify", str(root)]) == 0
    # the file is gone: the states of the intake stay, with the reason
    (e / "log.json").chmod(0o644)
    (e / "log.json").unlink()
    md, js = _report(root)
    rows = js["webhook"]["batch_rows"]
    assert {r["signature_state"] for r in rows} == {"not checked"} and js["webhook"]["checked_at_report"] == 0
    assert all("not checked again at report time: the file is missing" in r["signature_reason"] for r in rows)
    _w(e / "log.json", json.dumps(posts).replace("Msg00001", "Msg0000X"))
    md, js = _report(root)
    assert "not checked again at report time: the file has changed" in js["webhook"]["batch_rows"][0]["signature_reason"]
