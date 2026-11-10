"""Event Webhook batches end to end (``--source sendgrid-webhook``).

Fixtures: the events are schema-derived, not captures. They are built here from the field lists of SendGrid's Event
Webhook reference and the event schemas of twilio/sendgrid-oai (fb95a935c87b): email, timestamp, event, smtp-id,
sg_event_id, sg_message_id and the per-type fields, with invented values (RFC 5737 addresses, .example domains,
invented IDs in the documented formats). They are signed with test keys by tests/sg_webhook_sign.py. The only data
signed by SendGrid are the SDK test vectors in tests/fixtures/sendgrid/webhook/sdk_vectors.json.
"""

import base64
import csv
import gzip
import json
from pathlib import Path

import duckdb
import pytest

from tests import sg_webhook_sign as SG
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid.webhook import intake as I

OK = (0, 1)
T0 = 1791244800   # 2026-10-06T00:00:00Z
V = json.loads((Path(__file__).parent / "fixtures" / "sendgrid" / "webhook" / "sdk_vectors.json").read_text())
K1, K2 = SG.private_key("webhook test key 1"), SG.private_key("webhook test key 2")
CSV_HEADER = ["processed", "message_id", "event", "api_key_id", "email", "originating_ip", "subject", "from"]
WH = "77d4a5da-7015-11ed-a1eb-0242ac120002"


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def ev(i: int, event: str = "processed", t: int | None = None, rcpt: str | None = None, **kw) -> dict:
    """A schema-derived event of message i."""
    mid = f"Msg{i:05d}AAAAAAAAAAAAAAAA"
    e = {"email": rcpt or f"user{i}@harbor.example", "event": event, "sg_event_id": f"{event[:4]}-{i:06d}-evt",
         "sg_message_id": f"{mid}.filterdrecv-5b8d7-1-6702A1B2-{i}.0", "timestamp": T0 + i if t is None else t}
    if event in ("processed", "delivered", "deferred", "bounce", "dropped"):
        e["smtp-id"] = f"<{mid}@ismtpd0001p1iad2.sendgrid.example>"
    if event in ("delivered", "deferred", "bounce"):
        e["ip"] = "198.51.100.25"
    if event == "delivered":
        e["response"] = "250 2.0.0 OK"
    if event in ("open", "click"):
        e.update(ip="203.0.113.77", useragent="Mozilla/5.0 (test)")
    if event == "click":
        e["url"] = "https://shop.example/offer"
    e.update(kw)
    return e


def signed(events: list[dict], d: int = K1, ts: str = str(T0 + 30)) -> tuple[bytes, str, str]:
    body = SG.body(events)
    return body, SG.sign(d, ts, body), ts


def _w(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode()
    path.write_bytes(data)
    path.chmod(0o444)
    return path


def _intake(root: Path, path: Path, *opts) -> int:
    return main(["intake", str(root), str(path), "--source", "sendgrid-webhook", *opts])


def _entries(root: Path) -> list[dict]:
    return json.loads((root / "case.json").read_text())["evidence"]


def _rows(root: Path, sql: str, params=None) -> list[tuple]:
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        return con.execute(sql, params or []).fetchall()
    finally:
        con.close()


def _report(root: Path, *extra) -> tuple[str, dict]:
    assert main(["sendgrid", "report", str(root), *extra]) in OK
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    return md, js


def _keyfile(ev_dir: Path, d: int, name: str = "key.txt") -> Path:
    return _w(ev_dir / name, SG.public_key_b64(d) + "\n")


def _states(root: Path, eid: int) -> list[tuple]:
    return _rows(root, "SELECT batch_index, signature_state FROM sg_webhook_batch WHERE evidence_id = ? "
                       "ORDER BY batch_index", [eid])


# ----- forms and states ------------------------------------------------------------------------------------------

def test_sdk_vector_a_is_valid_as_a_raw_body(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    body = base64.b64decode(V["A"]["body_b64"])
    _w(e / "vector_a.json", body)
    _w(e / "vector_a.headers.txt", SG.headers_block(V["A"]["signature"], V["A"]["timestamp"]))
    _w(e / "sendgrid.key", V["A"]["public_key"])
    assert _intake(root, e / "vector_a.json", "--public-key-file", str(e / "sendgrid.key")) == 0
    entry = _entries(root)[0]
    assert entry["form"] == "raw-body" and entry["signature_states"] == {"valid": 1}
    assert {s["role"] for s in entry["sidecars"]} == {"headers", "verification key"}
    (b,) = _rows(root, "SELECT body_bytes, body_sha256, wire_format, sorted_keys, signed_utc, byte_start, byte_length "
                       "FROM sg_webhook_batch")
    assert b[0] == 327 and b[2] is True and b[3] is True and b[5] == 0 and b[6] == 327
    assert str(b[4]) == "2020-09-14 19:41:42"


def test_concatenated_raw_bodies_with_one_header_block_each(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    b1, s1, t1 = signed([ev(1), ev(2)], K1)
    b2, s2, t2 = signed([ev(3), ev(4, "delivered")], K2, str(T0 + 40))
    _w(e / "posts.json", b1 + b2)
    _w(e / "posts.headers.txt", SG.headers_block(s1, t1) + "\r\n" + SG.headers_block(s2, t2))
    _keyfile(e, K1)
    assert _intake(root, e / "posts.json", "--public-key-file", str(e / "key.txt"), "--webhook-id", "wh-a") == 1
    assert _states(root, 1) == [(1, "valid"), (2, "invalid")]
    assert "verify with none of the keys tried" in capsys.readouterr().err
    starts = _rows(root, "SELECT byte_start, byte_length FROM sg_webhook_batch ORDER BY batch_index")
    assert starts == [(0, len(b1)), (len(b1), len(b2))]
    assert _rows(root, "SELECT DISTINCT webhook_id FROM sg_webhook_batch") == [("wh-a",)]


def test_a_logged_post_with_body_or_body_b64(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    body, sig, ts = signed([ev(1), ev(1, "delivered")], K1)
    hdr = {"X-Twilio-Email-Event-Webhook-Signature": sig, "X-Twilio-Email-Event-Webhook-Timestamp": ts,
           "Authorization": "Bearer oauth-token-VALUE-1234"}
    lines = [{"received_utc": "2026-10-06T00:00:31Z", "webhook_id": "wh-1", "headers": hdr,
              "body_b64": base64.b64encode(body).decode()},
             {"received_utc": "2026-10-06T00:00:32+00:00", "headers": [[k, v] for k, v in hdr.items()],
              "body": body.decode()}]
    _w(e / "log.jsonl", "\n".join(json.dumps(x) for x in lines) + "\n")
    _keyfile(e, K1)
    assert _intake(root, e / "log.jsonl", "--public-key-file", str(e / "key.txt")) == 0
    rows = _rows(root, "SELECT form, signature_state, webhook_id, received_utc, header_names, body_bytes "
                       "FROM sg_webhook_batch ORDER BY batch_index")
    assert [r[:3] for r in rows] == [("batch-log", "valid", "wh-1"), ("batch-log", "valid", None)]
    assert str(rows[0][3]) == "2026-10-06 00:00:31" and rows[0][5] == len(body)
    assert "Authorization" in rows[0][4]
    pointers = [r[0] for r in _rows(root, "SELECT json_pointer FROM sg_webhook_event ORDER BY ordinal")]
    assert pointers == ["#1/body/0", "#1/body/1", "#2/body/0", "#2/body/1"]
    raw = (root / "analysis" / "valkyrie" / "evidence.duckdb").read_bytes()
    assert b"oauth-token-VALUE-1234" not in raw


def test_events_only_and_a_reencoded_body(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    _w(e / "events.jsonl", "\n".join(json.dumps(x) for x in [ev(1), ev(2)]) + "\n")
    assert _intake(root, e / "events.jsonl") == 0
    entry = _entries(root)[0]
    assert entry["form"] == "events-only" and entry["signature_states"] == {"not checkable": 1}
    # The same events signed as a body, then saved pretty-printed: the bytes SendGrid signed are gone.
    body, sig, ts = signed([ev(3), ev(4)], K1)
    _w(e / "pretty.json", json.dumps(json.loads(body), indent=2))
    _w(e / "pretty.headers.txt", SG.headers_block(sig, ts))
    _keyfile(e, K1)
    assert _intake(root, e / "pretty.json", "--public-key-file", str(e / "key.txt")) == 1
    (r,) = _rows(root, "SELECT signature_state, wire_format, signature_reason FROM sg_webhook_batch "
                       "WHERE evidence_id = 2")
    assert r[0] == "does not verify" and r[1] is False and "re-encoded" in r[2]


def test_missing_headers_and_malformed_signature_are_not_checkable(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    body, sig, ts = signed([ev(1)], K1)
    _w(e / "nohdr.json", body)
    assert _intake(root, e / "nohdr.json") == 0
    _w(e / "bad.json", body)
    _w(e / "bad.headers.txt", SG.headers_block(sig[:-4] + "!!!!", ts))
    assert _intake(root, e / "bad.json") == 0
    _w(e / "onlyts.json", body)
    _w(e / "onlyts.headers.txt", f"X-Twilio-Email-Event-Webhook-Timestamp: {ts}\r\n")
    assert _intake(root, e / "onlyts.json") == 0
    reasons = [r[0] for r in _rows(root, "SELECT signature_reason FROM sg_webhook_batch ORDER BY evidence_id")]
    assert "were not kept" in reasons[0]
    assert reasons[1].startswith("malformed signature header")
    assert "Signature header was not kept" in reasons[2]
    assert {r[0] for r in _rows(root, "SELECT signature_state FROM sg_webhook_batch")} == {"not checkable"}


def _snapshot(root: Path, name: str, d: int, wid: str = WH, collected: str = "2026-10-06T12:00:00Z",
              label: str = "S1", **settings) -> int:
    """Intake a configuration snapshot that holds the Event Webhook settings of ``wid`` with the key of ``d``."""
    from datetime import datetime

    from tests import sg_config_fixtures as CF
    hook = dict(CF.Account().webhooks[0], id=wid, public_key=SG.public_key_b64(d) if d else None, **settings)
    folder = root / "evidence" / name
    p = CF.write_response(folder, "event_webhooks",
                          f"{CF.API}/user/webhooks/event/settings/all?include=account_status_change",
                          {"max_allowed": 5, "webhooks": [hook]},
                          datetime.strptime(collected, "%Y-%m-%dT%H:%M:%SZ"))
    CF.read_only(folder)
    return main(["intake", str(root), str(p), "--source", "sendgrid-config", "--collected-utc", collected,
                 "--snapshot", label])


def test_no_key_is_not_checked_and_a_snapshot_key_checks_it_at_report_time(tmp_path, monkeypatch):
    root = _case(tmp_path)
    e = root / "evidence"
    body, sig, ts = signed([ev(1), ev(1, "delivered")], K1)
    _w(e / "b.json", body)
    _w(e / "b.headers.txt", SG.headers_block(sig, ts))
    assert _intake(root, e / "b.json", "--webhook-id", WH) == 1
    assert _states(root, 1) == [(1, "not checked")]
    assert "no verification key in the case" in _rows(root, "SELECT signature_reason FROM sg_webhook_batch")[0][0]
    assert _snapshot(root, "snap", K1) in OK
    md, js = _report(root)
    assert js["webhook"]["states"] == {"valid": 1} and js["webhook"]["checked_at_report"] == 1
    assert "1 batch(es) were checked again when this report ran" in md
    # the store keeps what intake found, and verify expects exactly that
    assert _states(root, 1) == [(1, "not checked")]
    assert main(["verify", str(root)]) == 0
    # a batch taken in after the snapshot is valid at intake, with the snapshot's key
    _w(e / "c.json", body)
    _w(e / "c.headers.txt", SG.headers_block(sig, ts))
    assert _intake(root, e / "c.json", "--webhook-id", WH) == 0
    (r,) = _rows(root, "SELECT signature_state, key_source, key_webhook_id FROM sg_webhook_batch WHERE evidence_id = 3")
    assert r[0] == "valid" and "configuration snapshot S1" in r[1] and r[2] == WH
    assert main(["verify", str(root)]) == 0


def test_a_snapshot_key_of_another_webhook_is_not_tried_and_one_names_the_webhook_of_an_unrecorded_batch(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    assert _snapshot(root, "snap", K1, wid=WH) in OK
    body, sig, ts = signed([ev(1)], K1)
    for name in ("other", "unrecorded"):
        _w(e / f"{name}.json", body)
        _w(e / f"{name}.headers.txt", SG.headers_block(sig, ts))
    assert _intake(root, e / "other.json", "--webhook-id", "another-webhook") == 1
    assert _intake(root, e / "unrecorded.json") == 0
    rows = _rows(root, "SELECT signature_state, signature_reason, webhook_id, key_webhook_id, keys_tried "
                       "FROM sg_webhook_batch ORDER BY evidence_id")
    assert rows[0][0] == "not checked" and "keys of other webhooks only" in rows[0][1] and rows[0][4] == []
    assert rows[1][0] == "valid" and rows[1][2] is None and rows[1][3] == WH
    md, js = _report(root)
    whs = {r["evidence_id"]: r["webhook"] for r in js["webhook"]["batch_rows"]}
    assert whs == {2: "another-webhook", 3: WH}


def test_the_same_content_under_another_path_is_a_repeated_observation_counted_once(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    lines = [ev(1), ev(2), {"event": "open", "email": "user9@harbor.example", "timestamp": T0 + 9}]   # no sg_event_id
    data = "\n".join(json.dumps(x) for x in lines) + "\n"
    _w(e / "a.jsonl", data)
    _w(e / "copy" / "a.jsonl", data)
    assert _intake(root, e / "a.jsonl") == 0
    assert _intake(root, e / "copy" / "a.jsonl") == 0
    assert "repeated observation" in capsys.readouterr().err
    second = _entries(root)[1]
    assert second["same_content_as"] == 1 and second["records_parsed"] == 3
    ids = _rows(root, "SELECT count(DISTINCT record_id), count(*) FROM sg_webhook_event")
    assert ids == [(6, 6)]
    md, js = _report(root)
    w = js["webhook"]
    assert w["events_total"] == 6 and w["events_kept"] == 3
    assert w["duplicates"]["repeats_removed"] == 3 and w["duplicates"]["events_without_id"] == 1
    assert js["summary"]["totals"]["records"] == 3
    assert main(["verify", str(root)]) == 0
    # running the same intake again adds nothing
    assert _intake(root, e / "a.jsonl") in OK
    assert len(_entries(root)) == 2


def test_repeats_differing_copies_and_an_id_on_different_events(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    first = [ev(1), ev(2), ev(3, sg_event_id="shared"), ev(4, sg_event_id="shared")]
    again = [ev(1), ev(2, reason="changed"), ev(3, sg_event_id="shared"), ev(5)]
    _w(e / "one.jsonl", "\n".join(json.dumps(x) for x in first) + "\n")
    _w(e / "two.jsonl", "\n".join(json.dumps(x) for x in again) + "\n")
    assert _intake(root, e / "one.jsonl") == 0 and _intake(root, e / "two.jsonl") == 0
    md, js = _report(root)
    d = js["webhook"]["duplicates"]
    assert d["repeats_removed"] == 3 and d["events_repeated"] == 3 and d["differing_copies"] == 1
    # 'shared' is on two events that differ; the repeated copy of one of them is not counted again
    assert d["ids_on_different_events"] == 1 and d["events_with_shared_id"] == 2
    assert js["webhook"]["events_kept"] == 5 and js["summary"]["totals"]["records"] == 5
    assert "1 sg_event_id value(s) are on events that differ" in md and "(2 events); they are not merged" in md
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]
    with open(res / "webhook_duplicates.csv", newline="") as f:
        kinds = [r["kind"] for r in csv.DictReader(f)]
    assert sorted(kinds) == ["differing copy", "one ID on different events", "one ID on different events",
                             "one ID on different events", "repeat", "repeat"]


def test_an_event_also_in_an_activity_export_is_counted_once_and_webhook_only_events_are_reported(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    mid = lambda i: ev(i)["sg_message_id"]   # noqa: E731
    with open(e / "export.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(CSV_HEADER)
        w.writerow([T0 + 1, mid(1), "processed", "key-1", "user1@harbor.example", "192.0.2.10", "Hello", "a@x.example"])
        w.writerow([T0 + 2, mid(2), "processed", "key-1", "user2@harbor.example", "192.0.2.10", "Hello", "a@x.example"])
    (e / "export.csv").chmod(0o444)
    assert main(["intake", str(root), str(e / "export.csv"), "--source", "sendgrid-activity-csv", "--filter", "all",
                 "--requested-start", "2026-10-06T00:00:00Z", "--requested-end", "2026-10-06T00:01:00Z"]) in OK
    body, sig, ts = signed([ev(1), ev(2), ev(3, t=T0 + 7200), ev(1, "open", t=T0 + 50)], K1)
    _w(e / "b.json", body)
    assert _intake(root, e / "b.json") == 0
    entry = _entries(root)[1]
    assert entry["column_map"]["message_id"] == "sg_message_id" and "api_key_id" in entry["fields_not_in_export"]
    md, js = _report(root)
    assert js["summary"]["totals"]["records"] == 4
    o = js["webhook"]["overlap"]
    assert (o["with_activity_copy"], o["webhook_only"], o["webhook_only_outside_exports"]) == (2, 2, 1)
    assert "### Webhook events in the timeline" in md and "2 are in no activity export" in md
    # the copy from the export gives the key and the client IP to the merged record
    assert "`key-1`" in md and "`192.0.2.10`" in md
    assert main(["verify", str(root)]) == 0


def test_gzip_is_read_and_a_zip_is_refused(tmp_path, capsys):
    import zipfile
    root = _case(tmp_path)
    e = root / "evidence"
    body, sig, ts = signed([ev(1), ev(2)], K1)
    e.mkdir(exist_ok=True)
    with gzip.open(e / "b.json.gz", "wb") as f:
        f.write(body)
    (e / "b.json.gz").chmod(0o444)
    _w(e / "b.headers.txt", SG.headers_block(sig, ts))
    _keyfile(e, K1)
    assert _intake(root, e / "b.json.gz", "--public-key-file", str(e / "key.txt")) == 0
    assert _states(root, 1) == [(1, "valid")]
    assert _rows(root, "SELECT byte_start, byte_length FROM sg_webhook_batch") == [(0, len(body))]
    assert main(["verify", str(root)]) == 0
    with zipfile.ZipFile(e / "b.zip", "w") as z:
        z.writestr("b.json", body)
    capsys.readouterr()
    assert _intake(root, e / "b.zip") == 3
    assert "zip" in capsys.readouterr().err and len(_entries(root)) == 1


def test_options_that_do_not_fit_are_refused_before_anything_is_stored(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    body, sig, ts = signed([ev(1)], K1)
    _w(e / "a.json", body)
    _w(e / "b.json", body)
    _w(e / "h.txt", SG.headers_block(sig, ts))
    _w(e / "bad.key", "not a key\n")
    _w(tmp_path / "outside" / "key.txt", SG.public_key_b64(K1))
    cases = [(["--map", "a=ts"], "--map does not apply to --source sendgrid-webhook"),
             (["--encoding", "cp1252"], "--encoding does not apply"),
             (["--requested-start", "2026-10-06T00:00:00Z"], "--requested-start does not apply"),
             (["--request", "GET https://api.sendgrid.com/v3/x"], "--request does not apply"),
             (["--snapshot", "S1"], "--snapshot does not apply"),
             (["--webhook-id", " "], "--webhook-id must be the webhook's id"),
             (["--webhook-id", "x" * 201], "--webhook-id must be the webhook's id"),
             (["--public-key-file", str(e / "bad.key")], "malformed key"),
             (["--public-key-file", str(e / "missing.key")], "cannot read"),
             (["--public-key-file", str(tmp_path / "outside" / "key.txt")], "neither in the folder"),
             (["--assume-tz", "Not/AZone"], "--assume-tz")]
    for opts, text in cases:
        capsys.readouterr()
        assert _intake(root, e / "a.json", *opts) == 3, opts
        assert text in capsys.readouterr().err, opts
    capsys.readouterr()
    assert main(["intake", str(root), str(e / "a.json"), str(e / "b.json"), "--source", "sendgrid-webhook",
                 "--headers", str(e / "h.txt")]) == 3
    assert "--headers names the header file of one batch file" in capsys.readouterr().err
    assert _entries(root) == []
    assert _intake(root, e / "a.json", "--headers", str(e / "h.txt"), "--assume-tz", "Europe/Paris",
                   "--ts-format", "%d/%m/%Y %H:%M") in OK
    entry = _entries(root)[0]
    assert entry["assume_tz"] == "Europe/Paris" and entry["ts_format"] == "%d/%m/%Y %H:%M"
    assert [s["path"] for s in entry["sidecars"]] == ["evidence/h.txt"]


def test_files_that_are_no_batch_file_are_refused_naming_the_first_value(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    files = {
        "empty.json": (b" \n\t ", "is empty or holds only white space"),
        "page.html": (b"\n<html><body>502</body></html>", "an HTML or XML page"),
        "stats.json": (json.dumps([{"date": "2026-10-06", "stats": []}]).encode(),
                       "a Stats API response (intake it with --source sendgrid-stats-json)"),
        "logs.json": (json.dumps({"messages": []}).encode(), "--source sendgrid-email-logs"),
        "error.json": (json.dumps({"errors": [{"message": "secret-text"}]}).encode(), "an API error body"),
        "other.json": (json.dumps({"alpha": 1, "beta": "secret-text"}).encode(), "with the keys alpha, beta"),
        "number.json": (b"12345", "the first is a JSON number"),
        "utf16.json": ("[]".encode("utf-16"), "UTF-16 byte order mark"),
        "latin.json": (b'[{"event":"open","email":"caf\xe9@x.example"}]', "is not valid UTF-8"),
        "cut.json": (b'[{"event":"open"},{"event":', "not valid JSON"),
        "probes.jsonl": (b"\n".join(b'{"ping":%d}' % i for i in range(30)), "in its first 21 value(s)"),
    }
    for name, (data, text) in files.items():
        _w(e / name, data)
        capsys.readouterr()
        assert _intake(root, e / name) == 3, name
        err = capsys.readouterr().err
        assert text in err and "secret-text" not in err, (name, err)
    assert _entries(root) == []
    assert not (root / "analysis" / "valkyrie" / "work").exists() or \
        not list((root / "analysis" / "valkyrie" / "work").glob("webhook-*"))


def test_event_forms_of_the_reference_are_read_and_recorded(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    events = [
        ev(1, "Processed", category=["a", "b"]),                                   # a name in capitals
        ev(2, "open", t=(T0 + 2) * 1000 + 372, category="single"),                 # milliseconds
        ev(3, "click", t=str(T0 + 3)),                                             # seconds in a string
        ev(4, "bounce", t="06/10/2026 00:04", type="bounce", status="5.0.0"),      # text, read with --ts-format
        ev(5, "delivered", t="2026-10-06 02:00:05"),                               # text without a zone
        ev(6, "dropped", t="123456789"),                                           # the reference's 9-digit example
        ev(7, "deferred", timestamp=None),
        ev(8, "open", customerAccountNumber="55555", userid=7),                    # custom arguments
        {"event": "account_status_change", "sg_event_id": "acct-1", "timestamp": T0 + 9, "type": "compliance_suspend"},
    ]
    _w(e / "events.jsonl", "\n".join(json.dumps(x) for x in events) + "\n")
    assert _intake(root, e / "events.jsonl", "--assume-tz", "Europe/Paris", "--ts-format", "%d/%m/%Y %H:%M") == 1
    err = capsys.readouterr().err
    assert "2 event(s) without a usable timestamp (2 unparsed, 0 implausible)" in err
    assert "2 event time(s) are text without a time zone" in err and "read as Europe/Paris" in err
    assert "1 event name(s) not in lower case" in err and "2 top-level key name(s) outside the documented" in err
    entry = _entries(root)[0]
    assert entry["ts_forms"] == {"unix seconds": 3, "unix milliseconds": 1, "unix time in a string": 2, "text": 2,
                                 "none": 1}
    assert [x["key"] for x in entry["extra_keys"]] == ["customerAccountNumber", "userid"]
    rows = _rows(root, "SELECT ordinal, event, CAST(ts_utc AS VARCHAR), ts_precision, ts_assumed_tz, category, "
                       "bounce_type, extra_keys FROM sg_webhook_event ORDER BY ordinal")
    assert rows[0][1] == "processed" and rows[0][5] == '["a","b"]'
    assert rows[1][2] == "2026-10-06 00:00:02.372" and rows[1][3] == "ms" and rows[1][5] == '["single"]'
    assert rows[2][2] == "2026-10-06 00:00:03"
    assert rows[3][2] == "2026-10-05 22:04:00" and rows[3][4] is True and rows[3][6] == "bounce"
    assert rows[4][2] == "2026-10-06 00:00:05" and rows[4][4] is True
    assert rows[5][2] is None and rows[6][2] is None
    assert rows[7][7] == ["customerAccountNumber", "userid"] and rows[8][6] == "compliance_suspend"
    md, js = _report(root)
    assert "55555" not in md and "55555" not in json.dumps(js["webhook"])
    assert "`customerAccountNumber` (1)" in md
    assert "2 time(s) are text without a time zone and were read as Europe/Paris" in md
    assert main(["verify", str(root)]) == 0


def test_headers_of_a_post_keep_four_values_and_names_only_of_the_rest(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    body, sig, ts = signed([ev(1)], K1)
    extra = {f"X-Custom-{i}": f"value-{i}-SECRET" for i in range(70)}
    extra["Authorization"] = "Basic dXNlcjpTRUNSRVQtUEFTUw=="
    _w(e / "b.json", body)
    _w(e / "b.headers.txt", SG.headers_block(sig, ts, extra))
    _keyfile(e, K1)
    assert _intake(root, e / "b.json", "--public-key-file", str(e / "key.txt")) == 0
    (r,) = _rows(root, "SELECT signature_state, content_type, user_agent, len(header_names), headers_total, "
                       "had_authorization, list_contains(header_names, 'Authorization') FROM sg_webhook_batch")
    # 4 kept headers, 70 custom ones and Authorization: 75 in all, the first 64 names kept, Authorization counted
    assert r == ("valid", "application/json", "SendGrid Event API", 64, 75, True, False)
    raw = (root / "analysis" / "valkyrie" / "evidence.duckdb").read_bytes()
    assert b"SECRET" not in raw and b"dXNlcjpTRUNSRVQtUEFTUw" not in raw
    entry = _entries(root)[0]
    assert entry["batches_with_authorization_header"] == 1 and entry["batches_with_header_names_not_kept"] == 1
    md, js = _report(root)
    assert "1 POST(s) carry an Authorization header, whose value is not kept" in md
    assert "1 POST(s) have more than 64 request headers" in md
    assert "SECRET" not in md and "SECRET" not in json.dumps(js)


def test_show_prints_a_webhook_event_as_stored(tmp_path, capsys):
    root = _case(tmp_path)
    e = root / "evidence"
    _w(e / "b.json", signed([ev(1), ev(2)], K1)[0])
    assert _intake(root, e / "b.json") == 0
    (rid,) = _rows(root, "SELECT record_id FROM sg_webhook_event WHERE ordinal = 2")[0]
    capsys.readouterr()
    assert main(["show", str(root), rid[:16]]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["parsed_record"] == 2 and out["record"]["email"] == "user2@harbor.example"


def test_the_stage_file_is_removed_and_evidence_is_not_written(tmp_path):
    root = _case(tmp_path)
    e = root / "evidence"
    _w(e / "b.json", signed([ev(1)], K1)[0])
    before = {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in e.rglob("*") if p.is_file()}
    assert _intake(root, e / "b.json") == 0
    _report(root)
    assert main(["verify", str(root)]) == 0
    assert {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in e.rglob("*") if p.is_file()} == before
    assert not list((root / "analysis").rglob("webhook-*-events.csv"))
