"""One case that holds all six SendGrid source types, end to end through the CLI: an activity CSV export, an
activity export in JSON Lines, Stats API JSON, Email Logs searches and message details, Event Webhook batches signed
with a test key, and an account configuration snapshot whose Event Webhook settings hold that key.

Fixtures: schema-derived, not captures. The Email Logs responses come from tests/sg_emaillogs_fixtures.py
(tsg_logs_v3.json), the configuration responses from tests/sg_config_fixtures.py (the SendGrid OpenAPI
specification), the webhook bodies from tests/sg_webhook_sign.py (the form of SendGrid's SDK test vectors, signed with
a test key) with events built by sg_emaillogs_fixtures.event (the event schemas Email Logs and the Event Webhook
share), the activity CSV and JSON records from the Email Activity CSV column names (sg_emaillogs_fixtures.CSV_HEADER),
and the Stats API response in the documented GET /v3/stats shape. Every value is invented: RFC 5737 addresses,
.example domains, IDs in the documented formats. The Authorization lines in the Email Logs and configuration header
files are not what 'curl -D' writes (it writes response headers only); they stand for a header file saved with the
request headers in it, to show that no Authorization value is kept.

Every recipient address, teammate and subuser address, webhook URL path, ID and token, Authorization value, invite
token, snapshot label and text given at intake is a distinctive marker (MARKERS), so that a leak into a shareable
output is easy to find.

The case is built twice, with the files taken in by intake in two different orders: case A takes in the
configuration snapshot before the webhook file, case B after it.
"""

import csv
import json
import os
import re
import stat
from pathlib import Path

import duckdb
import pytest

from tests import sg_config_fixtures as fx
from tests import sg_emaillogs_fixtures as F
from tests import sg_webhook_sign as SG
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid.webhook import signature as S

OK = (0, 1)
T0 = F.T0                                   # 2026-10-06T00:00:00Z
WINDOW = (F.iso(T0), F.iso(T0 + 3600))      # the requested window of both activity exports
COLLECTED = "2026-10-06T15:00:00Z"          # the configuration snapshot
SNAP = "SNAPLABEL-ZQ-1"                     # its label
K1 = SG.private_key("v020 combined: the webhook's signing key")
KEY_B64 = SG.public_key_b64(K1)
KEY_ID = "kA1b2C3d4"                        # the API key of the sends
CLIENT_IP = "192.0.2.10"

WH = "77d4a5da-7015-11ed-a1eb-0242ac12f0a1"
SUBUSER_ID = 73914862
R1 = "quillon.rcptzq@lagoon-victim.example"    # M1: activity CSV, Email Logs detail and webhook batch
R2 = "marisol.rcptzq@lagoon-victim.example"    # M2: activity CSV and activity JSON
R3 = "ottilie.rcptzq@fjord-only.example"       # M3: webhook batch only, two hours after the exports' window
R4 = "berengar.rcptzq@fjord-only.example"      # M4: Email Logs detail only, inside the exports' window
R5 = "lucan.rcptzq@lagoon-victim.example"      # M5: an Email Logs search only
M1, M2, M3, M4, M5 = (F.sg_message_id(q, 0) for q in range(5))
RECIPIENTS = (R1, R2, R3, R4, R5)

MARKERS = {
    **{f"recipient {i}": r for i, r in enumerate(RECIPIENTS, 1)},
    **{f"recipient mailbox {i}": r.split("@")[0] for i, r in enumerate(RECIPIENTS, 1)},
    "teammate address": "tmmarker.zq@teammate-mail-zq.example",
    "teammate domain": "teammate-mail-zq",
    "teammate username": "tmuser-zq",
    "invitee address": "invitee.zq@invite-mail-zq.example",
    "invite token": "INVITETOKEN-ZQ-91",
    "subuser address": "submarker.zq@subuser-mail-zq.example",
    "subuser name": "subname-zq-mktg",
    "subuser ID": str(SUBUSER_ID),
    "webhook ID": WH,
    "webhook URL path": "hookpath-zq",
    "webhook URL token": "HOOKTOKEN-ZQ-55",
    "Authorization (webhook)": "AUTHVAL-ZQ-WEBHOOK",
    "Authorization (Email Logs)": "AUTHVAL-ZQ-LOGS",
    "Authorization (configuration)": "AUTHVAL-ZQ-CONFIG",
    "custom argument value": "CUSTOMARG-ZQ-31",
    "custom argument name": "zq_customer_ref",
    "verification key": KEY_B64[-40:],
    "verification key fingerprint": S.key_sha256(KEY_B64)[:16],
    "API key ID": KEY_ID,
    "snapshot label": SNAP,
    "note given at intake": "NOTEMARK-ZQ-44",
    "supplier given at intake": "SUPPLIERMARK-ZQ-45",
    "message ID": F.recv_msgid(0),
}


# ----- the evidence ----------------------------------------------------------------------------------------------

def _row(ts: int, mid: str, event: str, rcpt: str, req: int, key: str = "", ip: str = "", out_ip: str = "",
         out_type: str = "") -> dict:
    return {"processed": ts, "message_id": mid, "event": event, "api_key_id": key, "recv_message_id": F.recv_msgid(req),
            "subject": "Invoice", "from": "billing@sender.example", "email": rcpt, "originating_ip": ip,
            "outbound_ip": out_ip, "outbound_ip_type": out_type}


def _account() -> fx.Account:
    acc = fx.Account()
    acc.webhooks[0].update(id=WH, public_key=KEY_B64,
                           url=f"https://hooks.receiver-zq.example/{MARKERS['webhook URL path']}/in?token="
                               f"{MARKERS['webhook URL token']}")
    acc.teammates.append({"username": MARKERS["teammate username"], "email": MARKERS["teammate address"],
                          "first_name": "Tamsin", "last_name": "Markerova", "user_type": "teammate",
                          "is_admin": False, "phone": "", "scopes": ["mail.send"]})
    acc.pending.append({"email": MARKERS["invitee address"], "scopes": ["mail.send"], "is_admin": False,
                        "token": MARKERS["invite token"], "expiration_date": fx.unix("2026-10-09T00:00:00Z")})
    acc.subusers[0].update(id=SUBUSER_ID, username=MARKERS["subuser name"], email=MARKERS["subuser address"])
    return acc


def _write_evidence(ev: Path) -> list[Path]:
    """Every evidence file of the case, read-only; returns the files of the configuration snapshot."""
    ev.mkdir(parents=True, exist_ok=True)
    # Activity CSV: M1 sent and delivered, with api_key_id and originating_ip empty; M2 sent.
    rows = [_row(T0 + 60, M1, "processed", R1, 0),
            _row(T0 + 61, M1, "delivered", R1, 0, out_ip="198.51.100.25", out_type="dedicated"),
            _row(T0 + 120, M2, "processed", R2, 1, key=KEY_ID, ip=CLIENT_IP)]
    F.write_csv(ev / "activity.csv", rows)
    # Activity JSON (a support export in JSON Lines): the same M2 record.
    (ev / "support.jsonl").write_text(json.dumps(rows[2]) + "\n", encoding="utf-8")
    # Stats API (GET /v3/stats?aggregated_by=day).
    (ev / "stats.json").write_text(json.dumps([{"date": "2026-10-06", "stats": [
        {"metrics": {"processed": 4, "requests": 4, "delivered": 3}}]}]), encoding="utf-8")
    # Email Logs: a search of the parent account and one of the subuser over [T0, T0+15 min), and the details of M1
    # and M4 (each with its received event: the API key and the client IP of the send request).
    logs = ev / "email-logs"
    found = [F.search_message(M1, R1, T0 + 60.25), F.search_message(M2, R2, T0 + 120.25, "processed"),
             F.search_message(M4, R4, T0 + 240.25), F.search_message(M5, R5, T0 + 300.25)]
    F.write_pull(logs, "logs", [F.search_response(found), F.search_response([])],
                 bodies=[F.search_body(T0, T0 + 900), F.search_body(T0, T0 + 900, subuser=str(SUBUSER_ID))],
                 headers=[F.header_block(extra={"Authorization": f"Bearer {MARKERS['Authorization (Email Logs)']}"}),
                          F.header_block()])
    details = []
    for req, mid, rcpt, ts in ((0, M1, R1, T0 + 60), (3, M4, R4, T0 + 240)):
        d = F.detail(mid, rcpt, [F.received(req, ts, client_ip=CLIENT_IP, recipient_count=1, api_key_id=KEY_ID),
                                 F.event("processed", ts, rcpt, mid), F.event("delivered", ts + 1, rcpt, mid)],
                     api_key_id=KEY_ID, client_ip=CLIENT_IP)
        d["teammate"] = MARKERS["teammate username"]
        details.append(d)
    F.write_pull(logs, "details", details,
                 lines=[f"GET https://api.sendgrid.com/v3/logs/{d['sg_message_id']}" for d in details],
                 headers=[F.header_block() for _ in details])
    # Event Webhook: two POST bodies appended to one file, with one request header block each. Batch 1 holds the M1
    # events (the processed one with a custom argument), batch 2 those of M3, two hours later.
    e1 = F.event("processed", T0 + 60, R1, M1, **{MARKERS["custom argument name"]: MARKERS["custom argument value"]})
    b1 = SG.body([e1, F.event("delivered", T0 + 61, R1, M1)])
    b2 = SG.body([F.event("processed", T0 + 7200, R3, M3), F.event("delivered", T0 + 7201, R3, M3)])
    t1, t2 = str(T0 + 90), str(T0 + 7230)
    auth = {"Authorization": f"Bearer {MARKERS['Authorization (webhook)']}"}
    hook = ev / "webhook"
    hook.mkdir()
    (hook / "posts.json").write_bytes(b1 + b2)
    (hook / "posts.headers.txt").write_text(SG.headers_block(SG.sign(K1, t1, b1), t1, auth) + "\r\n"
                                            + SG.headers_block(SG.sign(K1, t2, b2), t2, auth), encoding="utf-8")
    # Account configuration: one snapshot of the whole pull list; the Event Webhook settings hold the key.
    files = fx.write_snapshot(ev / "config-S1", _account(), COLLECTED)
    h = ev / "config-S1" / "event_webhooks.headers.txt"
    h.write_text(h.read_text(encoding="utf-8").replace(
        "content-type: application/json\r\n",
        f"content-type: application/json\r\nauthorization: Bearer {MARKERS['Authorization (configuration)']}\r\n"),
        encoding="utf-8")
    for f in ev.rglob("*"):
        if f.is_file():
            f.chmod(0o444)
    return files


def _intake(root: Path, kind: str, cfg: list[Path]) -> int:
    ev = root / "evidence"
    given = ["--note", MARKERS["note given at intake"], "--received-from", MARKERS["supplier given at intake"]]
    window = ["--filter", "all", "--requested-start", WINDOW[0], "--requested-end", WINDOW[1], *given]
    if kind == "csv":
        return main(["intake", str(root), str(ev / "activity.csv"), "--source", "sendgrid-activity-csv", *window])
    if kind == "json":
        return main(["intake", str(root), str(ev / "support.jsonl"), "--source", "sendgrid-activity-json", *window])
    if kind == "stats":
        return main(["intake", str(root), str(ev / "stats.json"), "--source", "sendgrid-stats-json",
                     "--aggregated-by", "day", *given])
    if kind == "logs":
        return main(["intake", str(root), str(ev / "email-logs" / "logs.json"),
                     str(ev / "email-logs" / "details.json"), "--source", "sendgrid-email-logs", *given])
    if kind == "webhook":
        return main(["intake", str(root), str(ev / "webhook" / "posts.json"), "--source", "sendgrid-webhook",
                     "--webhook-id", WH, *given])
    assert kind == "config"
    # As the guide's loop does: one command per file, so that a refused file does not stop the others.
    return max(main(["intake", str(root), str(f), "--source", "sendgrid-config", "--snapshot", SNAP,
                     "--collected-utc", COLLECTED, *given]) for f in cfg)


ORDERS = {"A": ("csv", "json", "stats", "logs", "config", "webhook"),
          "B": ("webhook", "logs", "json", "config", "csv", "stats")}


def _build(base: Path, order: tuple[str, ...]) -> dict:
    root = base / "case"
    assert main(["case", "init", str(root)]) == 0
    cfg = _write_evidence(root / "evidence")
    rc = {"intake": {k: _intake(root, k, cfg) for k in order}}
    rc["verify"] = main(["verify", str(root)])
    rc["report"] = main(["sendgrid", "report", str(root)])
    rc["shareable"] = main(["sendgrid", "report", str(root), "--shareable"])
    rc["verify_after"] = main(["verify", str(root)])
    return {"root": root, "rc": rc}


@pytest.fixture(scope="module")
def cases(tmp_path_factory) -> dict:
    return {name: _build(tmp_path_factory.mktemp(f"v020-{name}"), order) for name, order in ORDERS.items()}


def _latest(root: Path, pattern: str) -> Path:
    return sorted((root / "reports").glob(pattern))[-1]


def _full(root: Path) -> tuple[str, dict]:
    return (_latest(root, "sendgrid-triage-*.md").read_text(encoding="utf-8"),
            json.loads(_latest(root, "sendgrid-triage-*.json").read_text(encoding="utf-8")))


def _shareable(root: Path) -> tuple[str, dict]:
    return (_latest(root, "sendgrid-shareable-*.md").read_text(encoding="utf-8"),
            json.loads(_latest(root, "sendgrid-shareable-*.json").read_text(encoding="utf-8")))


def _shareable_files(root: Path) -> list[Path]:
    """Every file of the shareable report: its Markdown and JSON and its folder of tables."""
    files = [p for p in (root / "reports").glob("sendgrid-shareable-*") if p.is_file()]
    for d in (root / "analysis" / "valkyrie" / "results").glob("sendgrid-shareable-*"):
        files += [p for p in d.rglob("*") if p.is_file()]
    return files


def _full_files(root: Path) -> list[Path]:
    files = [p for p in (root / "reports").glob("sendgrid-triage-*") if p.is_file()]
    for d in (root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"):
        files += [p for p in d.rglob("*") if p.is_file()]
    return files


def _rows(root: Path, sql: str) -> list[tuple]:
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


def _sections(md: str) -> list[tuple[int, str]]:
    return [(int(m.group(1)), m.group(2).strip()) for m in re.finditer(r"^## (\d+)\. (.+)$", md, re.M)]


def _section_text(md: str, n: int) -> str:
    m = re.search(rf"^## {n}\. .*?(?=^## \d+\. |\Z)", md, re.M | re.S)
    assert m, f"section {n}"
    return m.group(0)


# ----- 1. intake, verify and both reports -------------------------------------------------------------------------

@pytest.mark.parametrize("name", ORDERS)
def test_intake_of_all_six_types_then_verify_and_both_reports(cases, name):
    c = cases[name]
    root, rc = c["root"], c["rc"]
    assert all(v in OK for v in rc["intake"].values()), rc["intake"]
    assert rc["verify"] == 0 and rc["verify_after"] == 0
    assert rc["report"] in OK and rc["shareable"] in OK
    entries = json.loads((root / "case.json").read_text())["evidence"]
    assert {e["role"] for e in entries} == {"parsed"}
    per_type = {}
    for e in entries:
        per_type[e["source_type"]] = per_type.get(e["source_type"], 0) + 1
    assert per_type == {"sendgrid-activity-csv": 1, "sendgrid-activity-json": 1, "sendgrid-stats-json": 1,
                        "sendgrid-email-logs": 2, "sendgrid-webhook": 1, "sendgrid-config": 29}
    md, js = _full(root)
    assert js["packs"] == ["config", "email_logs", "webhook"]
    assert js["reconciliation"]["rows"][0]["stats_processed"] == 4
    smd, sjs = _shareable(root)
    assert sjs["packs"] == ["config", "email_logs", "webhook"]
    assert sjs["privacy"] == {"recipient_addresses_checked": 5, "evidence_without_recipient_column": [],
                              "recipient_masking": "on"}
    assert js["privacy"]["recipient_addresses_checked"] == 5


# ----- 2. one event in several sources is counted once ------------------------------------------------------------

@pytest.mark.parametrize("name", ORDERS)
def test_an_event_in_several_sources_is_counted_once(cases, name):
    root = cases[name]["root"]
    md, js = _full(root)
    t = js["summary"]["totals"]
    # M1 sent and delivered (CSV, Email Logs, webhook), M2 sent (CSV, JSON), M3 sent and delivered (webhook only),
    # M4 sent and delivered (Email Logs only): 7 events of 4 messages to 4 recipients.
    assert (t["records"], t["messages"], t["processed_records"], t["recipients"]) == (7, 4, 4, 4)
    assert {e["event"]: e["records"] for e in js["summary"]["events"]} == {"processed": 4, "delivered": 3}
    # Removed copies: M1's two events in two of its three sources each, and M2 in one of its two.
    removed = js["cross_file"]["exact_duplicates_removed"]
    assert sum(r["records"] for r in removed) == 5
    assert js["cross_file"]["unmatched_copies"] == [] and js["cross_file"]["possible_double_count"] == 0
    assert any("5 record(s) appear in more than one export" in h for h in js["headline"])
    # Each event's copy in the webhook batch is counted once in the pack too.
    w = js["webhook"]
    assert w["events_total"] == w["events_kept"] == 4 and w["duplicates"]["repeats_removed"] == 0


@pytest.mark.parametrize("name", ORDERS)
def test_events_only_in_the_webhook_or_email_logs_are_counted_and_flagged(cases, name):
    root = cases[name]["root"]
    md, js = _full(root)
    # Webhook only (M3, outside every export's window): counted, and its hour reads 'not covered, has records'.
    o = js["webhook"]["overlap"]
    assert (o["with_activity_copy"], o["webhook_only"], o["webhook_only_outside_exports"]) == (2, 2, 2)
    assert (o["webhook_only_from_utc"], o["webhook_only_to_utc"]) == ("2026-10-06T02:00:00Z", "2026-10-06T02:00:01Z")
    hour = next(h for h in js["summary"]["hourly"] if h["hour"] == "2026-10-06T02:00:00Z")
    assert hour["coverage"] == "not covered, has records"
    assert (hour["records"], hour["processed"], hour["delivered"], hour["dropped"]) == (2, 1, 1, None)
    assert "| 2026-10-06T02:00:00Z | ≥ 2 | ≥ 1 | ≥ 1 | n/a | n/a | n/a | not covered, has records |" in md
    rec = js["reconciliation"]["rows"][0]
    assert rec["activity_count_is"] == "lower bound"
    assert "1 'processed' record(s) on this day come from Email Logs message details or Event Webhook batches" \
        in rec["comparison"]
    smd, sjs = _shareable(root)
    assert ("Event Webhook: 2 analyzed record(s) are in the webhook batches and in no activity export, 2 of them in "
            "time no export covers.") in _section_text(smd, 1)
    # Email Logs only (M4 detailed, M5 only searched, both inside the time the searches and the exports cover):
    # counted in the comparison of the searches with the activity evidence.
    m = js["email_logs"]["activity_match"]
    assert m["state"] == "compared"
    assert m["totals"] == {"inventory_messages": 4, "with_processed_record": 2, "in_email_logs_only": 2,
                           "in_activity_only": 0}
    assert any(h.startswith("Email Logs: 2 of the 4 messages created in the time that both the searches and the "
                            "activity exports cover completely") for h in js["headline"])
    assert sjs["email_logs"]["activity_match"]["totals"]["in_email_logs_only"] == 2
    # M4's detail events are activity records: in the first hour, with M1 and M2.
    first = next(h for h in js["summary"]["hourly"] if h["hour"] == "2026-10-06T00:00:00Z")
    assert (first["records"], first["processed"], first["delivered"], first["coverage"]) == (5, 3, 2, "covered")
    # The check for minutes with no send in any export counts the sends the exports hold: M4's send at 00:04, which
    # only Email Logs holds, does not fill that minute (regression: it did, and hid the exports' gap there).
    assert js["cross_file"]["combined_empty_minute_ranges"] == [
        {"from_utc": "2026-10-06T00:00:00Z", "to_utc": "2026-10-06T00:01:00Z", "minutes": 1},
        {"from_utc": "2026-10-06T00:03:00Z", "to_utc": "2026-10-06T01:00:00Z", "minutes": 57}]
    assert any(h.startswith("Across all exports, 58 minute(s) between 2026-10-06T00:00:00Z and 2026-10-06T01:00:00Z")
               and "in 2 gap(s)" in h for h in js["headline"])


def test_sends_only_the_webhook_holds_do_not_fill_a_slice_the_exports_miss(tmp_path):
    """Two activity exports of adjacent 10-minute slices; the second holds sends at its first and last minute only,
    while the webhook batches hold a send in every minute. The minutes between are missing from every export, and the
    check across the exports says so (regression: the webhook's sends filled them and the check found no gap)."""
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    ev = root / "evidence"
    sends = [(T0 + 60 * i, F.sg_message_id(i, 0), f"slice{i}@harbor.example") for i in range(20)]
    in_exports = [s for i, s in enumerate(sends) if i < 10 or i in (10, 19)]
    for name, lo, hi in (("a.csv", T0, T0 + 600), ("b.csv", T0 + 600, T0 + 1200)):
        F.write_csv(ev / name, [_row(ts, mid, "processed", rcpt, 0, key=KEY_ID, ip=CLIENT_IP)
                                for ts, mid, rcpt in in_exports if lo <= ts < hi])
    (ev / "events.jsonl").write_text("".join(json.dumps(F.event("processed", ts, rcpt, mid)) + "\n"
                                             for ts, mid, rcpt in sends), encoding="utf-8")
    for f in ev.iterdir():
        f.chmod(0o444)
    for name, lo, hi in (("a.csv", T0, T0 + 600), ("b.csv", T0 + 600, T0 + 1200)):
        assert main(["intake", str(root), str(ev / name), "--source", "sendgrid-activity-csv", "--filter", "all",
                     "--requested-start", F.iso(lo), "--requested-end", F.iso(hi)]) in OK
    assert main(["intake", str(root), str(ev / "events.jsonl"), "--source", "sendgrid-webhook"]) == 0
    assert main(["sendgrid", "report", str(root)]) in OK
    md, js = _full(root)
    assert js["summary"]["totals"]["records"] == 20
    o = js["webhook"]["overlap"]
    assert o["webhook_only"] == 8 and o["webhook_only_outside_exports"] == 0
    assert js["cross_file"]["combined_empty_minute_ranges"] == [
        {"from_utc": "2026-10-06T00:11:00Z", "to_utc": "2026-10-06T00:19:00Z", "minutes": 8}]
    assert any(h.startswith("Across all exports, 8 minute(s) between 2026-10-06T00:00:00Z and 2026-10-06T00:20:00Z")
               for h in js["headline"])


# ----- 3. the API key and IP of an activity record from its Email Logs copy, in any intake order ------------------

def _order_free(js: dict) -> dict:
    """The parts of the report JSON the attribution and the counts show, without evidence numbers."""
    s = js["summary"]
    el, w = js["email_logs"], js["webhook"]
    return {
        "attribution": el["attribution"],
        "totals": s["totals"],
        "events": s["events"],
        "api_keys": s["inventories"]["api_keys"],
        "originating_ips": s["inventories"]["originating_ips"],
        "hourly": s["hourly"],
        "first_ip": s["citations"]["first_processed"]["originating_ip"],
        "requests": el["requests"]["totals"],
        "activity_match": el["activity_match"]["totals"],
        "overlap": w["overlap"],
        "duplicates": w["duplicates"],
        "event_types": w["event_types"],
        "states": w["states"],
        "duplicates_removed": sum(r["records"] for r in js["cross_file"]["exact_duplicates_removed"]),
        "unmatched": js["cross_file"]["unmatched_copies"],
        "reconciliation": js["reconciliation"]["rows"],
    }


def test_an_empty_key_and_ip_come_from_the_email_logs_copy_whatever_the_intake_order(cases):
    views = {}
    for name in ORDERS:
        md, js = _full(cases[name]["root"])
        att = js["email_logs"]["attribution"]
        # M1's two CSV records leave both fields empty; the webhook copies have neither field; the Email Logs copy
        # has both. No copy holds a different value, so there is no conflict.
        assert att == {"state": "evaluated",
                       "api_key_id": [{"value": KEY_ID, "records": 2, "processed": 1}],
                       "originating_ip": [{"value": CLIENT_IP, "records": 2, "processed": 1}],
                       "api_key_id_total": 1, "originating_ip_total": 1}
        keys = js["summary"]["inventories"]["api_keys"]["top"]
        assert [(k["api_key_id"], k["records"], k["processed"]) for k in keys] == [(KEY_ID, 5, 3)]
        ips = js["summary"]["inventories"]["originating_ips"]["top"]
        assert [(i["ip"], i["records"], i["processed"], i["api_keys"]) for i in ips] == [(CLIENT_IP, 5, 3, 1)]
        assert js["summary"]["citations"]["first_processed"]["originating_ip"] == CLIENT_IP
        assert not any("hold different values" in h or "could not be matched" in h for h in js["headline"])
        assert any("2 activity record(s) without an api_key_id take the key from their Email Logs copy" in h
                   for h in js["headline"])
        views[name] = _order_free(js)
    assert views["A"] == views["B"]


# ----- 4. the verification key from a configuration snapshot, before and after the webhook file -------------------

def test_the_snapshot_key_verifies_the_batches_taken_in_before_or_after_it(cases):
    fp = S.key_sha256(KEY_B64)
    expect = {"A": ("valid", "intake"), "B": ("not checked", "report")}
    for name, (stored, checked) in expect.items():
        root = cases[name]["root"]
        # What intake found is kept in the store; the report checks a 'not checked' batch again.
        assert _rows(root, "SELECT batch_index, signature_state FROM sg_webhook_batch ORDER BY batch_index") == \
            [(1, stored), (2, stored)]
        md, js = _full(root)
        w = js["webhook"]
        assert w["states"] == {"valid": 2}
        for b in w["batch_rows"]:
            assert b["signature_state"] == "valid" and b["checked"] == checked
            assert b["key_sha256"] == fp and b["webhook"] == WH
            assert b["key_source"].startswith(f"configuration snapshot {SNAP} (evidence ") and WH in b["key_source"]
        assert w["checked_at_report"] == (2 if name == "B" else 0)
        assert ("2 batch(es) were checked again when this report ran" in md) == (name == "B")
        assert any(h.startswith("Event Webhook: 2 batch(es) have a valid signature") for h in js["headline"])
        assert not any("not checked" in h for h in js["headline"])
        # The settings of the same snapshot say what the webhook sends.
        conf = {r["event"]: r["configured"] for r in w["event_types"] if r["events"]}
        assert conf == {"processed": f"set to send in snapshot {SNAP}", "delivered": f"set to send in snapshot {SNAP}"}
        assert w["settings_conflicts"] == 0
        assert cases[name]["rc"]["verify_after"] == 0
    # In case B the webhook file was taken in first, without a key in the case.
    assert cases["B"]["rc"]["intake"]["webhook"] == 1 and cases["A"]["rc"]["intake"]["webhook"] == 0


# ----- 5. section numbers and names --------------------------------------------------------------------------------

def _guide_sections() -> list[tuple[int, str]]:
    guide = (Path(__file__).parent.parent / "docs" / "sendgrid-triage.md").read_text(encoding="utf-8")
    part = guide.split("\n## Reading the report\n", 1)[1].split("\n## Output files\n", 1)[0]
    return [(int(m.group(1)), m.group(2).strip()) for m in re.finditer(r"^### (\d+)\. (.+)$", part, re.M)]


# Where the guide places the packs' blocks in the full report (Reading the report).
PACK_BLOCKS = {"### Configuration snapshots": 3, "### Email Logs responses": 3, "### Event Webhook batches": 3,
               "### Account changes with a known time": 4, "### Send requests per hour (Email Logs)": 4,
               "### Webhook events in the timeline": 4, "### Send requests (Email Logs `received` events)": 5,
               "### Email Logs inventory": 10}


@pytest.mark.parametrize("name", ORDERS)
def test_sections_are_numbered_one_after_the_other_as_the_guide_names_them(cases, name):
    root = cases[name]["root"]
    md, js = _full(root)
    full = _sections(md)
    assert [n for n, _ in full] == list(range(1, 14))
    assert full == _guide_sections()
    for heading, n in PACK_BLOCKS.items():
        assert heading + "\n" in _section_text(md, n), heading
        assert md.count(heading + "\n") == 1, heading
    smd, sjs = _shareable(root)
    shared = _sections(smd)
    assert [n for n, _ in shared] == list(range(1, 14))
    # The guide names three of the shareable report's sections: 1 (read first), 11 (account configuration, with
    # account_configuration.csv) and 13 (the privacy gate's count and the audit head, as in every report).
    assert shared[0] == (1, "Read this first") and shared[10] == (11, "Account configuration")
    assert "snapshot 1 (parent account), collected 2026-10-06T15:00:00Z" in _section_text(smd, 11)
    s13 = _section_text(smd, 13)
    assert "checked by the privacy gate for the 5 recipient address(es) of the case" in s13
    assert "Audit chain head when this report was generated" in s13
    assert "Audit chain head when this report was generated" in _section_text(md, 13)


# ----- 6. privacy across the packs ---------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ORDERS)
def test_no_personal_data_or_secret_of_any_pack_reaches_the_shareable_report(cases, name):
    root = cases[name]["root"]
    files = _shareable_files(root)
    names = {p.name for p in files}
    assert {"account_configuration.csv", "email_logs_inventory.csv", "email_logs_request_sources.csv",
            "webhook_batches.csv"} <= names
    for p in files:
        text = p.read_bytes().decode("utf-8", errors="replace")
        for what, marker in MARKERS.items():
            assert marker not in text, (p.name, what)
    # The signature header values are request header values too.
    hdrs = (root / "evidence" / "webhook" / "posts.headers.txt").read_text(encoding="utf-8")
    sigs = re.findall(r"X-Twilio-Email-Event-Webhook-Signature: (\S+)", hdrs)
    assert len(sigs) == 2
    blob = "\n".join(p.read_bytes().decode("utf-8", errors="replace") for p in files)
    for s in sigs:
        assert s[:24] not in blob
    # What the shareable report does hold of the packs: counts, and the receiver's registrable domain.
    smd, sjs = _shareable(root)
    assert "receiver-zq[.]example" in _section_text(smd, 11)
    assert sjs["webhook"]["states"] == {"valid": 2} and sjs["config"] is not None


@pytest.mark.parametrize("name", ORDERS)
def test_the_full_report_holds_no_recipient_address_and_no_secret(cases, name):
    root = cases[name]["root"]
    files = _full_files(root)
    assert len(files) > 10
    for p in files:
        text = p.read_bytes().decode("utf-8", errors="replace")
        for r in RECIPIENTS:
            assert r not in text, (p.name, r)
        for what in ("invite token", "webhook URL token", "Authorization (webhook)", "Authorization (Email Logs)",
                     "Authorization (configuration)", "custom argument value", "teammate address",
                     "subuser address", "invitee address"):
            assert MARKERS[what] not in text, (p.name, what)
    md, js = _full(root)
    # People's addresses are shown by their domain, and the webhook URL without its query value.
    assert "<teammate>@teammate-mail-zq[.]example" in md and "<subuser>@subuser-mail-zq[.]example" in md


# ----- 7. the restricted folder of all packs, and its deletion -----------------------------------------------------

def _csv_rows(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def test_recipients_writes_every_packs_restricted_files_into_one_folder_and_delete_removes_it(cases):
    root = cases["B"]["root"]
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    (rdir,) = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))
    names = sorted(p.name for p in rdir.iterdir())
    assert names == sorted(["README.txt", "recipients.csv", "clicked.csv", "campaign_recipients.csv",
                            "earliest_recipients.csv", "repeat_recipients.csv", "senders_also_recipients.csv",
                            "senders.csv", "account_people.csv", "account_secrets.csv", "account_senders.csv",
                            "email_logs_search_recipients.csv"])
    assert stat.S_IMODE(os.stat(rdir).st_mode) == 0o700
    assert all(stat.S_IMODE(os.stat(p).st_mode) == 0o600 for p in rdir.iterdir())
    # Activity records of every source, each recipient once: the webhook-only R3 and the Email-Logs-only R4 too.
    recips = {r["email"]: r for r in _csv_rows(rdir / "recipients.csv")}
    assert sorted(recips) == sorted([R1, R2, R3, R4])
    assert {e: (r["records"], r["sends"]) for e, r in recips.items()} == \
        {R1: ("2", "1"), R2: ("1", "1"), R3: ("2", "1"), R4: ("2", "1")}
    # The recipients of the Email Logs searches, R5 (searched only) among them.
    assert sorted(r["email"] for r in _csv_rows(rdir / "email_logs_search_recipients.csv")) == \
        sorted([R1, R2, R4, R5])
    people = (rdir / "account_people.csv").read_text(encoding="utf-8")
    for what in ("teammate address", "subuser address", "invitee address", "subuser name"):
        assert MARKERS[what] in people, what
    secrets = (rdir / "account_secrets.csv").read_text(encoding="utf-8")
    assert MARKERS["invite token"] in secrets and MARKERS["webhook URL token"] in secrets
    readme = (rdir / "README.txt").read_text(encoding="utf-8")
    for n in names:
        if n != "README.txt":
            assert f"{n}: " in readme, n
    assert main(["verify", str(root)]) == 0
    assert main(["sendgrid", "recipients", str(root), "--delete", str(rdir)]) == 0
    assert not rdir.exists()
    assert main(["verify", str(root)]) == 0


def test_a_case_without_activity_records_keeps_sections_8_and_9(tmp_path):
    # Configuration snapshots only: no activity export, Email Logs message detail or webhook batch. Sections 8 and
    # 9 are still written, as not evaluable, so the numbering has no gap.
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    cfg = _write_evidence(root / "evidence")
    assert _intake(root, "config", cfg) in OK
    assert main(["sendgrid", "report", str(root)]) in OK
    md, js = _full(root)
    assert [n for n, _ in _sections(md)] == list(range(1, 14))
    assert _sections(md) == _guide_sections()
    assert js["targeting"] is None
    assert "Not evaluable: the case holds no activity records" in _section_text(md, 8)
    assert "Not evaluable:" in _section_text(md, 9)


@pytest.mark.parametrize("name", ORDERS)
def test_the_configuration_and_email_logs_leads_use_one_sending_window(cases, name):
    # The webhook-only send two hours after the exports' window (M3) widens neither: the window is drawn from the
    # records that have a copy in an activity export.
    _, js = _full(cases[name]["root"])
    cw, lw = js["config"]["window"], js["email_logs"]["requests"]["leads"]["window"]
    assert (cw["first_utc"], cw["last_utc"]) == (lw["from_utc"], lw["to_utc"])
    assert lw["basis"] == "the activity exports"
    assert cw["last_utc"] < F.iso(T0 + 3600)
