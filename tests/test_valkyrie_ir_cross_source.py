"""Tests of what the core analysis says when a case holds several kinds of SendGrid evidence: sends that only Email
Logs message details or Event Webhook batches hold in time the activity exports cover, the section 1 item of a case
without an activity export, the minutes of the comparison with SendGrid's statistics, repeat messages of messages
that have no subject or From, and sections 8 and 9 of a report without activity records.

Fixtures: schema-derived, not captures. The Email Logs responses come from tests/sg_emaillogs_fixtures.py
(tsg_logs_v3.json), the configuration responses from tests/sg_config_fixtures.py (the SendGrid OpenAPI
specification), the Event Webhook events from sg_emaillogs_fixtures.event, the activity CSV rows from the Email
Activity CSV column names (sg_emaillogs_fixtures.CSV_HEADER), and the Stats API response in the documented
GET /v3/stats shape. Every value is invented: RFC 5737 addresses, .example domains, IDs in the documented formats.
"""

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from tests import sg_config_fixtures as fx
from tests import sg_emaillogs_fixtures as F
from valkyrie_ir.cli import main

OK = (0, 1)
T0 = F.T0                       # 2026-10-06T00:00:00Z
IP = "192.0.2.10"
KEY = "kA1b2C3d4"


# ----- helpers -----------------------------------------------------------------------------------------------------

def _case(tmp_path: Path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    (root / "evidence").mkdir(exist_ok=True)
    return root


def _row(i: int, ts: float, rcpt: str, event: str = "processed") -> dict:
    return {"processed": ts, "message_id": F.sg_message_id(i, 0), "event": event, "api_key_id": KEY,
            "recv_message_id": F.recv_msgid(i), "subject": "Invoice", "from": "billing@sender.example", "email": rcpt,
            "originating_ip": IP, "outbound_ip": "", "outbound_ip_type": ""}


def _csv(root: Path, rows: list[dict], lo: float, hi: float, name: str = "activity.csv", extra=()) -> int:
    p = F.write_csv(root / "evidence" / name, rows)
    p.chmod(0o444)
    return main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--filter", "all",
                 "--requested-start", F.iso(lo), "--requested-end", F.iso(hi), *extra])


def _webhook(root: Path, events: list[dict], name: str = "hook.jsonl") -> int:
    p = root / "evidence" / name
    p.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    p.chmod(0o444)
    return main(["intake", str(root), str(p), "--source", "sendgrid-webhook"])


def _detail(i: int, rcpt: str, ts: float) -> dict:
    mid = F.sg_message_id(i, 0)
    return F.detail(mid, rcpt, [F.received(i, ts), F.event("processed", ts, rcpt, mid)])


def _details(root: Path, name: str, details: list[dict]) -> int:
    ev = root / "evidence"
    p = F.write_pull(ev, name, details, lines=[f"GET https://api.sendgrid.com/v3/logs/{d['sg_message_id']}"
                                                for d in details], headers=[F.header_block() for _ in details])
    for f in ev.glob(name + ".*"):
        f.chmod(0o444)
    return main(["intake", str(root), str(p), "--source", "sendgrid-email-logs"])


def _search_pull(root: Path, name: str, found: list[dict], lo: float, hi: float) -> int:
    ev = root / "evidence"
    p = F.write_pull(ev, name, [F.search_response(found)], bodies=[F.search_body(lo, hi)],
                     headers=[F.header_block(date=hi + 3600)])
    for f in ev.glob(name + ".*"):
        f.chmod(0o444)
    return main(["intake", str(root), str(p), "--source", "sendgrid-email-logs"])


def _stats(root: Path, processed: int, day: str = "2026-10-06") -> int:
    p = root / "evidence" / "stats.json"
    p.write_text(json.dumps([{"date": day, "stats": [{"metrics": {"processed": processed, "requests": processed,
                                                                  "delivered": processed}}]}]), encoding="utf-8")
    p.chmod(0o444)
    return main(["intake", str(root), str(p), "--source", "sendgrid-stats-json", "--aggregated-by", "day"])


def _report(root: Path, shareable: bool = False) -> tuple[int, str, dict]:
    rc = main(["sendgrid", "report", str(root)] + (["--shareable"] if shareable else []))
    pat = "sendgrid-shareable-*" if shareable else "sendgrid-triage-*"
    md = sorted((root / "reports").glob(pat + ".md"))[-1].read_text(encoding="utf-8")
    js = json.loads(sorted((root / "reports").glob(pat + ".json"))[-1].read_text(encoding="utf-8"))
    return rc, md, js


def _section(md: str, n: int) -> str:
    return md.split(f"\n## {n}. ", 1)[1].split("\n## ", 1)[0]


def _table(root: Path, name: str) -> list[dict]:
    path = sorted((root / "analysis" / "valkyrie" / "results").glob(f"sendgrid-2*/{name}"))[-1]
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


# ----- 1. sends that only pack evidence holds, in time the exports cover completely --------------------------------

def test_sends_only_a_webhook_holds_in_time_the_exports_cover_are_flagged(tmp_path):
    """An export covers 00:00 to 01:00 and holds 3 sends; the webhook batches hold the same 3 and 2 more of other
    messages inside that hour, and 1 two hours later. The 2 are sends the exports miss (regression: the report said
    'No coverage problems were detected' and exited 0)."""
    root = _case(tmp_path)
    sends = [(i, T0 + 600 * i, f"user{i}@harbor.example") for i in range(6)]      # 00:00, 00:10 ... 00:50
    assert _csv(root, [_row(i, ts, r) for i, ts, r in sends if i in (0, 2, 5)], T0, T0 + 3600) in OK
    events = [F.event("processed", ts, r, F.sg_message_id(i, 0)) for i, ts, r in sends if i != 4]
    events.append(F.event("processed", T0 + 3 * 3600, "late@harbor.example", F.sg_message_id(9, 0)))
    assert _webhook(root, events) in OK
    rc, md, js = _report(root)
    assert rc == 1
    miss = js["cross_file"]["sends_missing_from_exports"]
    assert miss == {"state": "evaluated", "reason": None, "records": 2, "messages": 2,
                    "records_without_message_id": 0, "from_utc": F.iso(T0 + 600), "to_utc": F.iso(T0 + 1800),
                    "evidence_ids": [2]}
    item = next(h for h in js["headline_items"] if "are held only by Email Logs message details or Event Webhook" in
                h["text"])
    assert item["attention"] is True
    assert item["text"].startswith(f"2 'processed' record(s) of 2 message(s) between {F.iso(T0 + 600)} and "
                                   f"{F.iso(T0 + 1800)} are held only by")
    assert "the exports miss these sends, or a filter recorded for an export (§2) leaves them out." in item["text"]
    assert item["text"] in _section(md, 1).replace("\n", " ")
    assert "No coverage problems were detected" not in md
    rc, smd, sjs = _report(root, shareable=True)
    assert rc == 1
    assert any(x.startswith("2 'processed' record(s) between") and "the exports miss these sends" in x
               for x in sjs["read_first"])


def test_a_send_an_export_holds_under_another_time_is_not_called_missing(tmp_path):
    """The webhook holds a 'processed' event of a message the export also holds a 'processed' record of, 5 seconds
    apart (not matched as copies): the export does hold a send of that message, so it is not listed as missing."""
    root = _case(tmp_path)
    assert _csv(root, [_row(0, T0 + 60, "user0@harbor.example"), _row(1, T0 + 120, "user1@harbor.example")],
                T0, T0 + 3600) in OK
    assert _webhook(root, [F.event("processed", T0 + 65, "user0@harbor.example", F.sg_message_id(0, 0))]) in OK
    rc, md, js = _report(root)
    miss = js["cross_file"]["sends_missing_from_exports"]
    assert (miss["state"], miss["records"], miss["records_without_message_id"]) == ("evaluated", 0, 0)
    assert not any("the exports miss these sends" in h for h in js["headline"])


def test_sends_missing_is_not_evaluable_without_an_export_or_without_pack_records(tmp_path):
    root = _case(tmp_path)
    assert _csv(root, [_row(0, T0 + 60, "user0@harbor.example")], T0, T0 + 3600) in OK
    rc, md, js = _report(root)
    miss = js["cross_file"]["sends_missing_from_exports"]
    assert miss["state"] == "not evaluable" and miss["records"] is None
    assert miss["reason"] == "no Email Logs message detail or Event Webhook batch is in the case"


def test_an_export_without_sends_covers_no_time_for_the_missing_sends(tmp_path):
    """The export holds only 'delivered' records (an export filtered to deliveries): it cannot show a send, so the
    webhook's sends in its window are not called missing from it; section 1 says the check is not evaluable."""
    root = _case(tmp_path)
    assert _csv(root, [_row(0, T0 + 60, "user0@harbor.example", "delivered")], T0, T0 + 3600) in OK
    assert _webhook(root, [F.event("processed", T0 + 30, "user0@harbor.example", F.sg_message_id(0, 0)),
                           F.event("processed", T0 + 90, "user1@harbor.example", F.sg_message_id(1, 0))]) in OK
    rc, md, js = _report(root)
    miss = js["cross_file"]["sends_missing_from_exports"]
    assert (miss["state"], miss["records"], miss["pack_sends"]) == ("not evaluable", None, 2)
    assert miss["reason"] == "no activity export holds a 'processed' event"
    item = next(h for h in js["headline_items"] if h["text"].startswith("Whether the activity exports miss sends"))
    assert item["attention"] is True and "hold 2 'processed' record(s) that no export has a copy of" in item["text"]
    rc, smd, sjs = _report(root, shareable=True)
    assert any(x.startswith("Whether the activity exports miss sends is not evaluable") for x in sjs["read_first"])


# ----- 2. a case without activity exports ---------------------------------------------------------------------------

def _no_export_item(js: dict) -> dict:
    return next(h for h in js["headline_items"] if h["text"].startswith("No activity export is in the case"))


def test_a_case_with_only_webhook_records_gets_a_section_1_item_and_exit_1(tmp_path):
    """Regression: a case whose activity records come only from Event Webhook batches said no coverage problems
    were detected."""
    root = _case(tmp_path)
    p = root / "evidence" / "posts.json"
    events = [F.event("processed", T0 + 60 * i, f"user{i}@harbor.example", F.sg_message_id(i, 0)) for i in range(3)]
    assert _webhook(root, events) in OK
    rc, md, js = _report(root)
    assert rc == 1 and not p.exists()
    item = _no_export_item(js)
    assert item["attention"] is True
    assert "the 3 analyzed record(s) come from Email Logs message details or Event Webhook batches (evidence 1)" \
        in item["text"]
    assert "Every count of activity records in §4 to §10 is a lower bound" in item["text"]
    assert "cannot be detected as missing" in item["text"]
    assert "are not counted from activity records" not in item["text"]      # no Email Logs search, no statistics
    assert js["headline_items"][0] == item
    assert "No coverage problems were detected" not in md
    assert js["cross_file"]["sends_missing_from_exports"]["state"] == "not evaluable"
    rc, smd, sjs = _report(root, shareable=True)
    assert rc == 1
    assert sjs["read_first"][0].startswith("No activity export is in the case: the analyzed records come from Email "
                                           "Logs message details or Event Webhook batches, which cover no time.")
    assert "Every count of activity records is a lower bound" in sjs["read_first"][0]


def test_no_export_item_does_not_call_the_exact_email_logs_day_a_lower_bound(tmp_path):
    """Email Logs details of 4 messages and a complete search over the whole UTC day that returns them: §10 marks
    the day's search count exact and shows SendGrid's figure, so section 1 must limit 'lower bound' to the counts of
    activity records (regression: 'Every count in §4 to §10 is a lower bound')."""
    root = _case(tmp_path)
    details, found = [], []
    for i in range(4):
        rcpt, ts = f"user{i}@victim.example", T0 + 60 * i
        details.append(_detail(i, rcpt, ts))
        found.append(F.search_message(F.sg_message_id(i, 0), rcpt, ts + 0.25))
    assert _details(root, "details", details) in OK
    assert _search_pull(root, "logs", found, T0, T0 + 86400) in OK
    assert _stats(root, 4) in OK
    # A day's count is exact only when a snapshot lists the account's subusers completely: here, none.
    cfg = fx.write_response(root / "evidence" / "cfg", "subusers", f"{fx.API}/subusers?limit=100&offset=0", [],
                            datetime(2026, 10, 7, tzinfo=timezone.utc))
    for f in (root / "evidence" / "cfg").glob("*"):
        f.chmod(0o444)
    assert main(["intake", str(root), str(cfg), "--source", "sendgrid-config",
                 "--collected-utc", "2026-10-07T00:00:00Z"]) in OK
    rc, md, js = _report(root)
    assert rc == 1
    assert "| 2026-10-06 | 4 | 4 | 0 | exact |" in _section(md, 10)
    item = _no_export_item(js)["text"]
    assert "Every count in §4 to §10 is a lower bound" not in item
    assert "Every count of activity records in §4 to §10 is a lower bound" in item
    assert ("The message counts of the Email Logs searches and SendGrid's own statistics in §10 are not counted from "
            "activity records, so this does not apply to them.") in item
    # the day's row of the Stats comparison names the evidence the sends come from
    row = js["reconciliation"]["rows"][0]
    assert row["activity_count_is"] == "lower bound" and row["activity_minutes_covered"] == 0
    assert ("4 'processed' record(s) on this day come from Email Logs message details or Event Webhook batches, which "
            "do not cover time: they can miss messages") in row["comparison"]
    assert "yet the exports hold" not in row["comparison"]
    rc, smd, sjs = _report(root, shareable=True)
    assert rc == 1
    assert any(x.startswith("No activity export is in the case") and "Every count of activity records is a lower "
               "bound" in x for x in sjs["read_first"])


def test_a_case_without_activity_records_names_what_the_report_still_holds(tmp_path):
    """Configuration snapshots only, then with SendGrid statistics: section 1 says which parts hold no activity
    records and names the other parts only when they have content."""
    root = _case(tmp_path)
    files = fx.write_snapshot(root / "evidence" / "cfg", fx.Account(), "2026-10-06T15:00:00Z")
    for f in (root / "evidence" / "cfg").glob("*"):
        f.chmod(0o444)
    for f in files:
        assert main(["intake", str(root), str(f), "--source", "sendgrid-config", "--snapshot", "S1",
                     "--collected-utc", "2026-10-06T15:00:00Z"]) in OK
    rc, md, js = _report(root)
    assert rc in OK
    item = _no_export_item(js)
    assert item["attention"] is False
    assert "no other evidence holds activity records" in item["text"]
    assert "§4 to §9 hold no activity records" in item["text"]
    assert ("§4 lists the account changes with a known time" in item["text"]) == bool(js["config"]["timeline"]["total"])
    assert "§10 holds" not in item["text"]
    assert js["targeting"] is None
    assert "Not evaluable: the case holds no activity records" in _section(md, 8)
    assert "Not evaluable:" in _section(md, 9)
    assert "more than 400 days" not in _section(md, 4)
    assert _stats(root, 7) in OK
    rc, md, js = _report(root)
    assert "§10 holds SendGrid's statistics" in _no_export_item(js)["text"]
    assert "the Email Logs inventory" not in _no_export_item(js)["text"]


# ----- 3. the minutes of the comparison with SendGrid's statistics ------------------------------------------------------

def test_minutes_with_sends_count_only_sends_the_exports_hold_in_covered_time(tmp_path):
    """One export of 00:00 to 00:10 with sends in 3 minutes; webhook sends in 5 other minutes of the day, and one
    export record that trails the window. Regression: the minutes with sends counted all of them (9) next to 10
    covered minutes, and could exceed the covered minutes."""
    root = _case(tmp_path)
    rows = [_row(i, T0 + 60 * i + 5, f"user{i}@harbor.example") for i in range(3)]
    rows.append(_row(7, T0 + 3600 + 5, "trail@harbor.example"))          # outside the requested window
    assert _csv(root, rows, T0, T0 + 600) in OK
    assert _webhook(root, [F.event("processed", T0 + 7200 + 60 * i, f"hook{i}@harbor.example",
                                   F.sg_message_id(20 + i, 0)) for i in range(5)]) in OK
    assert _stats(root, 9) in OK
    rc, md, js = _report(root)
    row = js["reconciliation"]["rows"][0]
    assert (row["activity_minutes_covered"], row["activity_minutes_with_sends"]) == (10, 3)
    assert row["activity_processed_messages"] == 9 and row["activity_count_is"] == "lower bound"
    assert "5 'processed' record(s) on this day come from Email Logs message details or Event Webhook batches" \
        in row["comparison"]
    assert "1 'processed' record(s) on this day lie outside the time the exports cover" in row["comparison"]
    assert "Exports cover 10 of 1,440 minutes of this UTC day (whole or in part) and have send events in 3 of them" \
        in row["comparison"]
    # section 1 does not call the day's figure what the exports hold: 5 of its sends come from the webhook
    assert row["activity_sends_from_other_evidence"] == 5
    item = next(h for h in js["headline"] if h.startswith("SendGrid statistics: 9 messages processed"))
    assert ("the activity evidence (the exports, and Email Logs message details or Event Webhook batches for 5 "
            "'processed' record(s)) holds at least 9 (100.0%), and the exports cover only 10 of its 1,440 minutes") \
        in item
    assert "the exports hold" not in item


def test_a_day_with_sends_only_a_webhook_holds_in_covered_time_is_a_lower_bound(tmp_path):
    """The export covers the whole UTC day and holds 2 sends; the webhook holds a third inside that day. The day's
    figure (3) is more than the exports hold and cannot be called exact: the exports miss a send."""
    root = _case(tmp_path)
    assert _csv(root, [_row(0, T0 + 60, "user0@harbor.example"), _row(1, T0 + 86000, "user1@harbor.example")],
                T0, T0 + 86400) in OK
    assert _webhook(root, [F.event("processed", T0 + 4000, "user2@harbor.example", F.sg_message_id(2, 0))]) in OK
    assert _stats(root, 3) in OK
    rc, md, js = _report(root)
    assert rc == 1
    row = js["reconciliation"]["rows"][0]
    assert (row["activity_processed_messages"], row["activity_count_is"]) == (3, "lower bound")
    assert row["activity_sends_from_other_evidence"] == 1 and row["activity_minutes_covered"] == 1440
    assert ("1 'processed' record(s) on this day are held only by Email Logs message details or Event Webhook batches "
            "although they lie in time the exports cover, so the exports can miss more") in row["comparison"]
    assert js["cross_file"]["sends_missing_from_exports"]["records"] == 1


def test_covered_minutes_count_the_clock_minutes_the_covered_time_touches(tmp_path):
    """A window from 00:00:30 to 00:02:30 touches 3 clock minutes and holds a send in each. Regression: the covered
    minutes were the covered seconds rounded up (2), fewer than the minutes with sends (3)."""
    root = _case(tmp_path)
    rows = [_row(i, T0 + ts, f"user{i}@harbor.example") for i, ts in enumerate((40, 70, 140))]
    assert _csv(root, rows, T0 + 30, T0 + 150) in OK
    assert _stats(root, 3) in OK
    rc, md, js = _report(root)
    row = js["reconciliation"]["rows"][0]
    assert (row["activity_minutes_covered"], row["activity_minutes_with_sends"]) == (3, 3)


def test_covered_minutes_of_two_windows_inside_one_minute_count_it_once():
    from valkyrie_ir.sendgrid.analyze import covered_minutes
    d0 = datetime(2026, 10, 6)
    iv = [{"_lo": d0.replace(second=5), "_hi": d0.replace(second=15)},
          {"_lo": d0.replace(second=40), "_hi": d0.replace(minute=1, second=10)},
          {"_lo": d0.replace(hour=23, minute=59, second=30), "_hi": d0.replace(day=7, minute=5)}]
    assert covered_minutes(iv, d0, d0.replace(day=7)) == 3
    assert covered_minutes(iv, d0.replace(day=7), d0.replace(day=8)) == 5
    assert covered_minutes([], d0, d0.replace(day=7)) == 0


def test_a_copy_kept_apart_from_its_export_record_is_not_a_send_from_other_evidence(tmp_path):
    """An Email Logs detail holds the 'processed' event of a message the export holds too, with another client IP,
    so the two copies are kept apart (and section 1 says so). The message is one the exports hold: the day's figure
    is still what the exports hold."""
    root = _case(tmp_path)
    rcpt = "user0@harbor.example"
    assert _csv(root, [_row(0, T0 + 60, rcpt), _row(1, T0 + 86000, "user1@harbor.example")], T0, T0 + 86400) in OK
    mid = F.sg_message_id(0, 0)
    d = F.detail(mid, rcpt, [F.received(0, T0 + 60, client_ip="203.0.113.99"), F.event("processed", T0 + 60, rcpt, mid)],
                 client_ip="203.0.113.99")
    assert _details(root, "details", [d]) in OK
    assert _stats(root, 2) in OK
    rc, md, js = _report(root)
    assert js["cross_file"]["same_event_in_several_files_after_dedup"] == 2
    row = js["reconciliation"]["rows"][0]
    assert row["activity_processed_messages"] == 2 and "activity_sends_from_other_evidence" not in row
    assert "held only by Email Logs message details" not in row["comparison"]
    assert any(h.startswith("SendGrid statistics: 2 messages processed on 2026-10-06; the exports hold 2 (100.0%)")
               for h in js["headline"])
    assert js["cross_file"]["sends_missing_from_exports"]["records"] == 0


# ----- 4. repeat messages -------------------------------------------------------------------------------------------

def test_repeat_messages_count_messages_that_only_a_webhook_holds(tmp_path):
    """One recipient gets one message the export holds (with a subject and From) and two more that only the webhook
    batches hold (no subject, no From). Regression: only messages with a subject or From were counted, so the
    recipient was not a repeat recipient at all."""
    root = _case(tmp_path)
    again, once = "again@harbor.example", "once@harbor.example"
    assert _csv(root, [_row(0, T0 + 60, again), _row(1, T0 + 120, once)], T0, T0 + 3600) in OK
    events = [F.event("processed", T0 + 60, again, F.sg_message_id(0, 0)),
              F.event("processed", T0 + 7200, again, F.sg_message_id(5, 0)),
              F.event("delivered", T0 + 7205, again, F.sg_message_id(5, 0)),
              F.event("processed", T0 + 7300, again, F.sg_message_id(6, 0))]
    assert _webhook(root, events) in OK
    rc, md, js = _report(root)
    assert rc in OK
    rr = js["targeting"]["trends"]["repeat_recipients"]
    assert rr["recipients_sent_more_than_once"] == 1 and rr["max_sends_to_one_recipient"] == 3
    rank = _table(root, "repeat_recipients_by_rank.csv")
    assert [(r["rank"], r["messages"]) for r in rank] == [("1", "3")]
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    rdir = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    with open(rdir / "repeat_recipients.csv", newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert [(r["email"], r["messages"]) for r in rows] == [(again, "3")]


# ----- 5. values one pack shows for another ---------------------------------------------------------------------------

def test_the_event_webhook_part_names_a_snapshot_by_its_label_as_shown(tmp_path):
    """A snapshot label that is an e-mail-like text is shown as `<email>` by the account configuration part and by
    the Event Webhook part that names the snapshot whose settings it uses: the label as given is in neither."""
    from tests import sg_webhook_sign as SG
    from tests.test_valkyrie_ir_webhook import K1, ev, signed
    root = _case(tmp_path)
    e = root / "evidence"
    label = "mona.view@people-rx.example"
    settings = {"max_allowed": 5, "webhooks": [{
        "id": fx.uid(9), "friendly_name": None, "enabled": True, "url": "https://hooks.receiver.example/sendgrid",
        "processed": True, "delivered": True, "deferred": False, "dropped": False, "bounce": False, "open": False,
        "click": False, "spam_report": False, "unsubscribe": False, "group_unsubscribe": False,
        "group_resubscribe": False, "account_status_change": False, "created_date": "2026-10-01T00:00:00Z",
        "updated_date": "2026-10-01T00:00:00Z", "public_key": SG.public_key_b64(K1)}]}
    (e / "cfg").mkdir()
    (e / "cfg" / "event_webhooks.json").write_text(json.dumps(settings), encoding="utf-8")
    (e / "cfg" / "event_webhooks.request.txt").write_text(
        "GET https://api.sendgrid.com/v3/user/webhooks/event/settings/all?include=account_status_change\n",
        encoding="utf-8")
    assert main(["intake", str(root), str(e / "cfg" / "event_webhooks.json"), "--source", "sendgrid-config",
                 "--snapshot", label, "--collected-utc", "2026-10-06T12:00:00Z"]) in OK
    body, sig, ts = signed([ev(1), ev(1, "delivered")])
    (e / "post.json").write_bytes(body)
    (e / "post.headers.txt").write_text(SG.headers_block(sig, ts), encoding="utf-8")
    assert main(["intake", str(root), str(e / "post.json"), "--source", "sendgrid-webhook"]) in OK
    rc, md, js = _report(root, shareable=True)
    assert rc in OK
    rc, md, js = _report(root)
    assert [s["snapshot"] for s in js["config"]["snapshots"]] == ["<email>"]
    assert "### State at snapshot `<email>` (parent account)" in md
    assert "set to send in snapshot \\<email\\>" in md
    assert label not in md and "people-rx" not in md
    assert js["webhook"]["states"] == {"valid": 1}
    for p in list((root / "reports").glob("*")) + list((root / "analysis" / "valkyrie" / "results").rglob("*.csv")):
        assert label not in p.read_text(encoding="utf-8", errors="replace"), p


def test_a_webhook_copy_and_a_json_export_copy_with_one_category_string_are_one_event(tmp_path):
    """An activity export in JSON gives a record's category as the string 'promo', the Event Webhook event of the
    same send as the array ["promo"], and a CSV export as the cell promo: each is stored as the JSON array, so the
    three copies are one event."""
    root = _case(tmp_path)
    mid, rcpt, ts = F.sg_message_id(0, 0), "user0@harbor.example", T0 + 60
    rec = {"processed": ts, "message_id": mid, "event": "processed", "email": rcpt, "category": "promo",
           "subject": "Invoice", "from": "billing@sender.example"}
    p = root / "evidence" / "support.jsonl"
    p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    p.chmod(0o444)
    window = ["--filter", "all", "--requested-start", F.iso(T0), "--requested-end", F.iso(T0 + 3600)]
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-json", *window]) in OK
    c = root / "evidence" / "activity.csv"
    c.write_text(f"processed,message_id,event,email,category\n{ts},{mid},processed,{rcpt},promo\n", encoding="utf-8")
    c.chmod(0o444)
    assert main(["intake", str(root), str(c), "--source", "sendgrid-activity-csv", *window]) in OK
    assert _webhook(root, [F.event("processed", ts, rcpt, mid, category=["promo"])]) in OK
    rc, md, js = _report(root)
    assert rc in OK
    assert js["summary"]["totals"]["records"] == 1
    assert sum(d["records"] for d in js["cross_file"]["exact_duplicates_removed"]) == 2
    assert js["cross_file"]["same_event_in_several_files_after_dedup"] == 0
    import duckdb
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    assert {r[0] for r in con.execute("SELECT category FROM sg_event").fetchall()} == {'["promo"]'}
    con.close()


def test_the_method_section_does_not_call_the_stored_records_verbatim(tmp_path):
    """'show' says the stored record is a CSV row's cells or the record's canonical JSON; §13 describes verify by
    the record as stored at intake."""
    root = _case(tmp_path)
    assert _csv(root, [_row(i, T0 + 60 * i, f"user{i}@harbor.example") for i in range(3)], T0, T0 + 3600) in OK
    rc, md, js = _report(root)
    method = _section(md, 13)
    assert "verbatim" not in method
    assert "derives every stored column again from the record as stored at intake" in method


def test_two_labels_that_would_be_shown_the_same_stay_two_snapshots(tmp_path):
    """Two snapshots labeled with different e-mail-like texts: both labels read `<email>`, the second with a number,
    so the report still holds two snapshots; a label that is a recipient address does not refuse the report."""
    root = _case(tmp_path)
    rcpt = "user0@harbor.example"
    assert _csv(root, [_row(0, T0 + 60, rcpt)], T0, T0 + 3600) in OK
    for n, (label, when) in enumerate(((rcpt, "2026-10-06T12:00:00Z"), ("ops@pull-host.example",
                                                                         "2026-10-07T12:00:00Z"))):
        folder = root / "evidence" / f"cfg{n}"
        f = fx.write_response(folder, "subusers", f"{fx.API}/subusers?limit=100&offset=0", [],
                              datetime.strptime(when, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc))
        assert main(["intake", str(root), str(f), "--source", "sendgrid-config", "--snapshot", label,
                     "--collected-utc", when]) in OK
    rc, md, js = _report(root, shareable=True)
    assert rc in OK
    rc, md, js = _report(root)
    assert sorted(s["snapshot"] for s in js["config"]["snapshots"]) == ["<email>", "<email> (2)"]
    for p in list((root / "reports").glob("*")) + list((root / "analysis" / "valkyrie" / "results").rglob("*.csv")):
        text = p.read_text(encoding="utf-8", errors="replace")
        assert rcpt not in text and "pull-host" not in text, p


# ----- 6. an intake run again ---------------------------------------------------------------------------------------

def test_an_intake_run_again_skips_a_file_at_its_own_path_whatever_bytes_an_earlier_file_has(tmp_path, capsys):
    """Three Email Logs search files, the last two with the same bytes (two empty hours): the third is a repeated
    observation of the second. Running the same intake again skips each file at its own path (regression: the third
    was added again on every run, because an earlier file had its bytes)."""
    root = _case(tmp_path)
    ev = root / "evidence"
    F.write_pull(ev, "logs-H00", [F.search_response([F.search_message(F.sg_message_id(0, 0), "a@harbor.example",
                                                                      T0 + 60.5)])],
                 bodies=[F.search_body(T0, T0 + 3600)], headers=[F.header_block(date=T0 + 4000)])
    F.write_pull(ev, "logs-H01", [F.search_response([])], bodies=[F.search_body(T0 + 3600, T0 + 7200)],
                 headers=[F.header_block(date=T0 + 8000)])
    F.write_pull(ev, "logs-H02", [F.search_response([])], bodies=[F.search_body(T0 + 7200, T0 + 10800)],
                 headers=[F.header_block(date=T0 + 12000)])
    for f in ev.glob("logs-*"):
        f.chmod(0o444)
    files = sorted(str(p) for p in ev.glob("logs-*.json") if not p.name.endswith(".request.json"))
    assert len(files) == 3
    for _ in range(3):
        assert main(["intake", str(root), *files, "--source", "sendgrid-email-logs"]) in OK
    ents = json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]
    assert [Path(e["path"]).name for e in ents] == ["logs-H00.json", "logs-H01.json", "logs-H02.json"]
    assert ents[2].get("same_content_as") == ents[1]["evidence_id"]
    err = capsys.readouterr().err
    assert err.count("logs-H02.json skipped: already in the case with the same SHA-256") == 2
    assert main(["verify", str(root)]) == 0
