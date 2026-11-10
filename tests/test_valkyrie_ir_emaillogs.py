"""Email Logs in the analysis and the reports: details joined to activity records (duplicates counted once, an empty
api_key_id filled from the Email Logs copy), search coverage per view, the inventory, its comparison with the
activity records, send requests and their leads, the shareable report, the restricted file and privacy.

Every input is synthetic, built by tests/sg_emaillogs_fixtures.py (schema-derived from tsg_logs_v3.json, not a
capture). The searches carry a fixed collection time (--collected-utc), so that what the retention leaves of their
windows does not depend on the day the tests run.
"""

import csv
import json
from pathlib import Path

from tests import sg_emaillogs_fixtures as F
from valkyrie_ir.cli import main

SRC = ["--source", "sendgrid-email-logs"]
OK = (0, 1)


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _lock(folder: Path) -> None:
    for f in folder.rglob("*"):
        if f.is_file():
            f.chmod(0o444)


def _csv(root: Path, rows, name="act.csv", lo=F.T0, hi=F.T0 + 3600) -> None:
    F.write_csv(root / "evidence" / name, rows)
    (root / "evidence" / name).chmod(0o444)
    assert main(["intake", str(root), str(root / "evidence" / name), "--source", "sendgrid-activity-csv",
                 "--filter", "all", "--requested-start", F.iso(lo), "--requested-end", F.iso(hi)]) in OK


def _intake(root: Path, *names) -> None:
    assert main(["intake", str(root), *[str(root / "evidence" / n) for n in names], *SRC,
                 "--collected-utc", "2026-10-09T12:00:00Z"]) in OK


def _report(root: Path, *extra) -> tuple[dict, str]:
    assert main(["sendgrid", "report", str(root), *extra]) in OK
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    return js, md


def _results(root: Path) -> Path:
    return sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]


def _table(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def test_details_join_their_activity_copies_and_fill_an_empty_api_key(tmp_path):
    root = _case(tmp_path)
    sc = F.scenario(requests=3, per_request=2)
    _csv(root, sc["rows"])
    F.write_pull(root / "evidence", "details", sc["details"])
    _lock(root / "evidence")
    _intake(root, "details.json")
    js, md = _report(root)
    t = js["summary"]["totals"]
    assert t["records"] == 12 and t["messages"] == 6 and t["processed_records"] == 6   # each event counted once
    assert js["cross_file"]["exact_duplicates_removed"] == [{"evidence_id": 1, "duplicate_of_evidence_id": 2,
                                                             "records": 12}]
    keys = js["summary"]["inventories"]["api_keys"]["top"]
    assert [(k["api_key_id"], k["processed"]) for k in keys] == [("kA1b2C3d4", 6)]
    att = js["email_logs"]["attribution"]
    assert att["state"] == "evaluated" and att["api_key_id"] == [{"value": "kA1b2C3d4", "records": 12,
                                                                  "processed": 6}]
    assert "`kA1b2C3d4`" in md.split("## 5.")[1].split("## 6.")[0]
    # the received events are requests, never activity records
    assert {e["event"] for e in js["summary"]["events"]} == {"processed", "delivered"}
    req = js["email_logs"]["requests"]["totals"]
    assert req["requests"] == 3 and req["received_records"] == 6 and req["repeated"] == 3 and req["recipients"] == 6


def test_the_same_detail_pulled_twice_is_counted_once(tmp_path):
    root = _case(tmp_path)
    sc = F.scenario(requests=2, per_request=1)
    ev = root / "evidence"
    F.write_pull(ev, "details", sc["details"] + sc["details"][:1])   # the first detail twice in one file
    (ev / "again").mkdir()
    F.write_pull(ev / "again", "details", sc["details"])              # and the whole file again elsewhere
    _lock(ev)
    _intake(root, "details.json", "again/details.json")
    js, _md = _report(root)
    assert js["summary"]["totals"]["records"] == 4 and js["summary"]["totals"]["messages"] == 2
    b = js["email_logs"]
    assert b["pack_duplicates_removed"] == 6   # 10 processed and delivered events, 4 kept
    assert b["details"]["details"] == 5 and b["details"]["messages"] == 2 and b["details"]["repeated"] == 3
    assert b["requests"]["totals"]["requests"] == 2


def test_search_coverage_per_view_with_gaps_truncation_and_failures(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    msgs = [F.search_message(F.sg_message_id(i, 0), f"r{i}@harbor.example", F.T0 + 10 * i) for i in range(10)]
    resp = [F.search_response(msgs[:3]), F.search_response(msgs[:3]), F.search_response(msgs[3:6]),
            F.error_body(), F.search_response([]), F.search_response([])]
    bodies = [F.search_body(F.T0, F.T0 + 60, limit=3),                          # full page: possibly truncated
              F.search_body(F.T0, F.T0 + 30, lo_op=">=", hi_op="<"),            # the truncated window's halves
              F.search_body(F.T0 + 30, F.T0 + 60),
              F.search_body(F.T0 + 60, F.T0 + 120),                             # failed (429)
              F.search_body(F.T0 + 120, F.T0 + 180, lo_op=">", hi_op="<"),      # leaves the instant +120 out
              F.search_body(F.T0, F.T0 + 600, subuser="12345678")]
    headers = [F.header_block(), F.header_block(), F.header_block(), F.header_block(429), F.header_block(),
               F.header_block()]
    F.write_pull(ev, "logs", resp, bodies=bodies, headers=headers)
    _lock(ev)
    _intake(root, "logs.json")
    js, md = _report(root)
    b = js["email_logs"]
    assert b["searches"]["total"] == 6 and b["searches"]["possibly_truncated"] == 1 and b["searches"]["failed"] == 1
    states = [s["state"] for s in b["search_rows"]]
    assert states[0].startswith("possibly truncated") and states[3] == "failed"
    views = {v["label"]: v for v in b["views"]}
    parent = views["parent account"]
    assert [w["from_utc"] for w in parent["windows"]] == ["2026-10-06T00:00:00Z", "2026-10-06T00:02:00Z (excluded)"]
    assert parent["gaps"] == ["2026-10-06T00:01:00Z to 2026-10-06T00:02:00Z"]
    assert views["subuser 12345678"]["windows"][0]["to_utc"] == "2026-10-06T00:10:00Z"
    heads = " ".join(js["headline"])
    assert "possibly truncated" in heads and "failed" in heads
    assert "Searches of different subusers are separate views" in md
    # messages are counted once, though the truncated search and its halves both return them
    inv = b["inventory"]
    assert inv["totals"]["messages"] == 6 and inv["totals"]["seen_more_than_once"] == 3
    assert inv["days"][0]["messages_are"] == "lower bound"
    rows = _table(_results(root) / "email_logs_searches.csv")
    assert len(rows) == 6 and "query" not in rows[0] and rows[3]["state"] == "failed"


def test_the_instant_between_two_exclusive_windows_is_a_gap(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    F.write_pull(ev, "logs", [F.search_response([]), F.search_response([])],
                 bodies=[F.search_body(F.T0, F.T0 + 60, lo_op=">", hi_op="<"),
                         F.search_body(F.T0 + 60, F.T0 + 120, lo_op=">", hi_op="<=")])
    _lock(ev)
    _intake(root, "logs.json")
    js, _md = _report(root)
    parent = js["email_logs"]["views"][0]
    assert parent["gaps"] == ["the instant 2026-10-06T00:01:00Z (in neither window)"]


def test_inventory_status_from_the_latest_response_and_set_differences(tmp_path):
    root = _case(tmp_path)
    sc = F.scenario(requests=4, per_request=1)
    ev = root / "evidence"
    # the activity export holds requests 0 to 2; request 3 is only in Email Logs; an extra activity message is not
    # in any search
    extra = F.scenario(requests=1, per_request=1, start=F.T0 + 600, domain="other.example")
    extra["rows"][0]["message_id"] = extra["rows"][1]["message_id"] = "ZZZZZZ.recvd-x.1"
    _csv(root, sc["rows"][:6] + extra["rows"])
    first = [dict(m, status="processed") for m in sc["messages"]]
    later = [dict(m, status="delivered") for m in sc["messages"]]
    F.write_pull(ev, "logs", [F.search_response(first), F.search_response(later)],
                 bodies=[F.search_body(F.T0, F.T0 + 900), F.search_body(F.T0, F.T0 + 900)],
                 headers=[F.header_block(date=F.T0 + 1000), F.header_block(date=F.T0 + 2000)])
    # the Email-Logs-only message is also detailed: its processed event is not an activity export's record
    F.write_pull(ev, "details", [sc["details"][3]])
    _lock(ev)
    _intake(root, "logs.json", "details.json")
    js, md = _report(root)
    b = js["email_logs"]
    inv = b["inventory"]
    assert inv["totals"]["messages"] == 4 and inv["totals"]["status_differs"] == 4
    assert {h["status"] for h in inv["hours"]} == {"delivered"}
    m = b["activity_match"]
    assert m["state"] == "compared"
    assert m["totals"] == {"inventory_messages": 4, "with_processed_record": 3, "in_email_logs_only": 1,
                           "in_activity_only": 1}
    assert any("1 of the 4 messages" in h for h in js["headline"])
    assert "### Email Logs inventory" in md and "in the activity evidence, not in Email Logs" in md


def test_subusers_without_a_search_make_the_comparison_not_comparable(tmp_path):
    root = _case(tmp_path)
    sc = F.scenario(requests=1, per_request=1)
    ev = root / "evidence"
    _csv(root, sc["rows"])
    F.write_pull(ev, "logs", [F.search_response(sc["messages"]), F.search_response([])],
                 bodies=[F.search_body(F.T0, F.T0 + 900), F.search_body(F.T0, F.T0 + 60, limit=1, subuser="777")])
    _lock(ev)
    _intake(root, "logs.json")
    js, _md = _report(root)
    m = js["email_logs"]["activity_match"]
    assert m["state"] == "compared"   # the subuser's search is complete over [T0, T0+60), which holds the message
    root2 = _case(tmp_path / "b")
    _csv(root2, sc["rows"])
    F.write_pull(root2 / "evidence", "logs", [F.search_response(sc["messages"]), F.error_body()],
                 bodies=[F.search_body(F.T0, F.T0 + 900), F.search_body(F.T0, F.T0 + 60, subuser="777")])
    _lock(root2 / "evidence")
    _intake(root2, "logs.json")
    js2, _md2 = _report(root2)
    m = js2["email_logs"]["activity_match"]
    assert m["state"] == "not comparable" and "777" in m["why"]


def _windows(lo: int, hi: int, step: int = 900) -> list[tuple[int, int]]:
    return [(t, min(t + step, hi)) for t in range(lo, hi, step)]


def _searches_of(messages: list[dict], windows: list[tuple[int, int]]) -> tuple[list, list]:
    """One complete search per window: the messages created in it, and its request body."""
    from datetime import datetime, timezone
    resp, bodies = [], []

    def created(m: dict) -> float:
        return datetime.fromisoformat(m["sg_message_id_created_at"].replace("Z", "+00:00")).astimezone(
            timezone.utc).timestamp()
    for lo, hi in windows:
        resp.append(F.search_response([m for m in messages if lo <= created(m) < hi]))
        bodies.append(F.search_body(lo, hi))
    return resp, bodies


def _detail_of(req: int, ts: int, to: str, key: str | None = "kA1b2C3d4", ip: str = "192.0.2.10",
               ua: str | None = "sendgrid/6.12.5;python", processed: bool = True, k: int = 0, **recv) -> dict:
    """A detail of recipient k of request req: a received event, and (unless ``processed`` is false) the message
    processed in the same second."""
    mid = F.sg_message_id(req, k)
    events = [F.received(req, ts, client_ip=ip, useragent=ua, api_key_id=key, recipient_count=1, **recv)]
    if processed:
        events.append(F.event("processed", ts, to, mid))
    return F.detail(mid, to, events, api_key_id=key if key is not None else "", client_ip=ip)


def test_new_client_ip_lead_and_its_not_evaluable_form(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    # the activity export holds the sends of the incident hour: the sending window
    sc = F.scenario(requests=2, per_request=1, start=F.T0 + 3600)
    _csv(root, sc["rows"], lo=F.T0 + 3600, hi=F.T0 + 7200)
    details = [
        _detail_of(10, F.T0, "old@harbor.example", key="kOld"),                         # the key before the window
        _detail_of(11, F.T0 + 3600, "new@harbor.example", key="kOld", ip="203.0.113.9"),  # a new IP for it, inside
        _detail_of(12, F.T0 + 3630, "x@harbor.example", key="kFresh", ip="203.0.113.9"),  # a key first seen inside
        _detail_of(13, F.T0 + 3640, "y@harbor.example", key=None, ip="198.51.100.7"),     # no key at all
    ]
    F.write_pull(ev, "details", details)
    _lock(ev)
    _intake(root, "details.json")
    js, md = _report(root)
    leads = js["email_logs"]["requests"]["leads"]
    assert leads["window_state"] == "known" and leads["window"]["from_utc"] == "2026-10-06T01:00:00Z"
    assert [(x["api_key_id"], x["client_ip"]) for x in leads["new_client_ips"]] == [("kOld", "203.0.113.9")]
    assert leads["new_client_ips"][0]["requests_with_key_before_window"] == 1
    assert [x["api_key_id"] for x in leads["keys_not_evaluable"]] == ["kFresh"]
    assert leads["requests_without_key_in_window"] == 1 and leads["client_ips_without_key_in_window"] == 1
    assert any("first send with an API key inside the sending window" in h for h in js["headline"])
    assert any("New client IPs are not evaluable for 1 send request(s)" in h for h in js["headline"])
    assert "Leads from the send requests (not verdicts)" in md
    rows = _table(_results(root) / "email_logs_leads.csv")
    assert {r["lead"] for r in rows} >= {"new client IP for this key", "key without a request before the window"}


def test_a_request_placed_by_its_received_time_before_the_window_is_not_evaluable(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=1, per_request=1, start=F.T0 + 3600)
    _csv(root, sc["rows"], lo=F.T0 + 3600, hi=F.T0 + 7200)
    # received before the window, and no 'processed' event of its message is in the evidence
    details = [_detail_of(20, F.T0 + 3590, "a@harbor.example", key="kOld", ip="203.0.113.9", processed=False),
               _detail_of(21, F.T0 + 3700, "b@harbor.example", key="kOld", ip="203.0.113.9")]
    F.write_pull(ev, "details", details)
    _lock(ev)
    _intake(root, "details.json")
    js, _md = _report(root)
    leads = js["email_logs"]["requests"]["leads"]
    assert leads["requests_placed_by_received_time_before_window"] == 1
    assert leads["new_client_ips"] == [] and leads["client_ips_placed_by_received_time_total"] == 1
    assert any("are placed by their received time and can lie inside the window" in h for h in js["headline"])


def test_a_case_with_only_email_logs_evidence(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=2, per_request=1)
    F.write_pull(ev, "logs", [F.search_response(sc["messages"])], bodies=[F.search_body(F.T0, F.T0 + 900)])
    _lock(ev)
    _intake(root, "logs.json")
    js, md = _report(root, "--shareable")
    b = js["email_logs"]
    assert js["packs"] == ["email_logs"] and js["has_activity"] and js["summary"]["totals"]["records"] == 0
    assert b["searches"]["total"] == 1 and b["inventory"]["totals"]["messages"] == 2
    assert b["requests"]["totals"]["requests"] == 0 and b["attribution"]["state"] == "not evaluable"
    assert b["activity_match"]["state"] == "not evaluable"
    assert "No send request is in the evidence: the evidence holds no message detail" in md
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    rdir = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    assert sorted(p.name for p in rdir.iterdir()) == ["README.txt", "email_logs_search_recipients.csv"]
    assert main(["verify", str(root)]) == 0


def test_drop_events_and_event_specific_fields_in_the_projection(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    mid = F.sg_message_id(1, 0)
    to = "jo@harbor.example"
    events = [F.received(1, F.T0, recipient_count=1),
              F.event("processed", F.T0, to, mid),
              F.event("drop", F.T0 + 1, to, mid),
              F.event("deferred", F.T0 + 2, to, mid),
              F.event("click", F.T0 + 60, to, mid, category=["promo"], asm_group_id=77),
              F.event("open", F.T0 + 50, "", mid)]            # an event without a recipient takes the detail's
    F.write_pull(ev, "details", [F.detail(mid, to, events, category=["news"], asm_group_id=12, template_id="d-1")])
    _lock(ev)
    _intake(root, "details.json")
    e = json.loads((root / "case.json").read_text())["evidence"][0]
    assert e["drop_events"] == 1 and e["column_map"]["category"] == "events[].category, else category"
    js, _md = _report(root)
    assert {x["event"]: x["records"] for x in js["summary"]["events"]} == {
        "processed": 1, "dropped": 1, "deferred": 1, "click": 1, "open": 1}
    assert any("1 event(s) named 'drop' are read as 'dropped'" in h for h in js["headline"])
    import duckdb
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        from valkyrie_ir.case import Case
        from valkyrie_ir.sendgrid.emaillogs import analysis
        rows = {r[0]: r[1:] for r in con.execute(
            f"""SELECT event, email, outbound_ip, reason, url_domain, user_agent, category, asm_group_id,
                       template_id, api_key_id, originating_ip, recv_message_id
                FROM ({analysis.projection_sql(Case.open(root))})""").fetchall()}
    finally:
        con.close()
    assert set(rows) == {"processed", "dropped", "deferred", "click", "open"}        # received is never projected
    assert rows["deferred"][:3] == (to, "198.51.100.25", "421 try again later")       # response read as the reason
    assert rows["dropped"][2] == "Bounced Address" and rows["dropped"][1] is None
    assert rows["click"][3] == "link.sender.example" and rows["click"][4] == "Mozilla/5.0 (recipient mail client)"
    assert rows["click"][5:7] == ('["promo"]', "77") and rows["processed"][5:7] == ('["news"]', "12")
    assert rows["open"][0] == to and rows["processed"][4] is None                      # the user agent is the recipient's
    assert rows["processed"][7:] == ("d-1", "kA1b2C3d4", "192.0.2.10", F.recv_msgid(1))


def test_details_at_the_event_cap_without_received(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    mid = F.sg_message_id(1, 0)
    opens = [F.event("open", F.T0 + 100 + i, "jo@harbor.example", mid, seed=str(i)) for i in range(100)]
    F.write_pull(ev, "details", [F.detail(mid, "jo@harbor.example", opens)])
    _lock(ev)
    _intake(root, "details.json")
    js, md = _report(root)
    d = js["email_logs"]["details"]
    assert d["at_event_cap"] == 1 and d["at_cap_without_received"] == 1 and d["without_received"] == 1
    assert d["without_processed"] == 1
    assert any("1 message detail(s) hold 100 events" in h and "1 of them have no received event" in h
               for h in js["headline"])
    assert any("1 message detail(s) have no received event" in x for x in js["cannot_see"])
    assert js["email_logs"]["requests"]["totals"]["requests"] == 0
    assert "No send request is in the evidence: no message detail in the evidence holds a received event" in md


def test_privacy_search_recipients_are_masked_and_kept_out_of_the_reports(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=1, per_request=1)
    sc["rows"][0]["subject"] = sc["rows"][1]["subject"] = "Invoice for zelda.quokka"
    _csv(root, sc["rows"])
    only = F.search_message(F.sg_message_id(9, 0), "zelda.quokka@harbor.example", F.T0 + 5, subject="Hi")
    F.write_pull(ev, "logs", [F.search_response(sc["messages"] + [only])], bodies=[F.search_body(F.T0, F.T0 + 900)])
    det = F.detail(only["sg_message_id"], only["to_email"], [
        F.received(9, F.T0 + 5, useragent="mailer (ops zelda.quokka@harbor.example)")])
    F.write_pull(ev, "details", [det])
    _lock(ev)
    _intake(root, "logs.json", "details.json")
    js, md = _report(root, "--shareable")
    texts = [md] + [p.read_text() for p in (root / "reports").glob("*") if p.is_file()]
    texts += [p.read_text() for p in (root / "analysis" / "valkyrie" / "results").rglob("*.csv")]
    for t in texts:
        assert "zelda.quokka@harbor.example" not in t
    subjects = js["summary"]["inventories"]["subjects"]["top"]
    assert subjects[0]["subject"] != "Invoice for zelda.quokka" and "zelda" not in subjects[0]["subject"]
    ua = js["email_logs"]["requests"]["sources"]["top"][0]["useragent"]
    assert "<email>" in ua
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    rdir = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    rows = _table(rdir / "email_logs_search_recipients.csv")
    assert {r["email"] for r in rows} == {"zelda.quokka@harbor.example", "user0x0@harbor.example"}
    assert "email_logs_search_recipients.csv: recipient addresses in Email Logs search results" in \
        (rdir / "README.txt").read_text()
    assert main(["verify", str(root)]) == 0


def test_shareable_holds_counts_and_indicators_only(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=2, per_request=2, key="kMarkerKeyId9")
    _csv(root, sc["rows"])
    F.write_pull(ev, "logs", [F.search_response(sc["messages"]), F.search_response([])],
                 bodies=[F.search_body(F.T0, F.T0 + 900), F.search_body(F.T0, F.T0 + 900, subuser="87654321")],
                 headers=[F.header_block(extra={"Authorization": "Bearer SG.MarkerKeyId.MarkerSecret",
                                                "set-cookie": "session=MarkerCookie"}), F.header_block()])
    F.write_pull(ev, "details", sc["details"],
                 lines=[f"GET https://api.sendgrid.com/v3/logs/{d['sg_message_id']}" for d in sc["details"]])
    _lock(ev)
    _intake(root, "logs.json", "details.json")
    _js, _md = _report(root, "--shareable")
    sj = json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text())
    smd = sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text()
    sb = sj["email_logs"]
    assert sj["packs"] == ["email_logs"]
    assert sb["searches"]["total"] == 2 and sb["details"]["details"] == 4 and sb["requests"]["requests"] == 2
    assert sb["client_ips"]["total"] == 1 and sb["client_ips"]["top"][0]["ip"] == "192.0.2.10"
    assert sb["user_agents"] == [{"useragent": "sendgrid/6.12.5;python", "requests": 2}]
    assert [d["messages"] for d in sb["messages_per_day"]] == [4]
    assert "### Email Logs responses" in smd and "### Send requests (Email Logs)" in smd
    assert "### Messages in the Email Logs searches" in smd and "Email Logs: 2 search response(s)" in smd
    assert "Email Logs search queries" in smd                   # the statement of what the report leaves out
    sdir = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-shareable-*"))[-1]
    assert {"email_logs_inventory.csv", "email_logs_request_sources.csv"} <= {p.name for p in sdir.iterdir()}
    shared = [smd, json.dumps(sj)] + [p.read_text() for p in sdir.iterdir()]
    for t in shared:
        for marker in ("kMarkerKeyId9", "87654321", "Invoice", "billing@", "user0x0", F.recv_msgid(0),
                       sc["messages"][0]["sg_message_id"], "sg_message_id_created_at", "Marker"):
            assert marker not in t, marker
    # of the response headers only Date and X-RateLimit-* values are kept, anywhere in the case
    import duckdb
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        names, rate = con.execute("SELECT CAST(header_names AS VARCHAR), CAST(ratelimit AS VARCHAR) "
                                  "FROM sg_logs_response WHERE evidence_id = 2 AND response_index = 1").fetchone()
    finally:
        con.close()
    kept = (root / "case.json").read_text() + (root / "logs" / "valkyrie-audit.jsonl").read_text() + names + rate
    assert "Authorization" in names and "Marker" not in kept


def test_requests_from_activity_records_with_a_received_event(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=2, per_request=1)
    # the activity export also holds the received event of request 0, and that of a request no detail shows
    rows = sc["rows"] + [
        {"processed": F.T0, "message_id": "", "event": "received", "api_key_id": "kA1b2C3d4",
         "recv_message_id": F.recv_msgid(0), "email": "", "originating_ip": "192.0.2.10"},
        {"processed": F.T0 + 300, "message_id": "", "event": "received", "api_key_id": "kOther",
         "recv_message_id": F.recv_msgid(7), "email": "", "originating_ip": "203.0.113.50"}]
    _csv(root, rows)
    F.write_pull(ev, "details", sc["details"])
    _lock(ev)
    _intake(root, "details.json")
    js, _md = _report(root)
    t = js["email_logs"]["requests"]["totals"]
    assert t["requests"] == 3 and t["from_activity_records"] == 2 and t["repeated"] == 1 and t["copies_differ"] == 0
    assert t["client_ips"] == 2 and t["api_keys"] == 2
    protocols = {p["protocol"]: p["requests"] for p in js["email_logs"]["requests"]["protocols"]}
    assert protocols == {"HTTP": 2, "(not in this source)": 1}


def test_a_request_takes_the_key_and_the_fields_its_copies_fill(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    # Two details of one request: the first received copy has no API key ID and no user agent; the detail carries
    # the key, and the other copy the user agent.
    a = _detail_of(1, F.T0, "a@harbor.example", key=None, ua=None, k=0)
    a["api_key_id"] = "kFromDetail"
    b = _detail_of(1, F.T0, "b@harbor.example", key=None, ua="curl/8.5.0", k=1)
    F.write_pull(ev, "details", [a, b])
    _lock(ev)
    _intake(root, "details.json")
    js, _md = _report(root)
    t = js["email_logs"]["requests"]["totals"]
    assert t["requests"] == 1 and t["key_absent"] == 0 and t["key_empty"] == 0 and t["without_user_agent"] == 0
    top = js["email_logs"]["requests"]["sources"]["top"]
    assert [(x["api_key_id"], x["useragent"], x["requests"]) for x in top] == [("kFromDetail", "curl/8.5.0", 1)]


def test_client_ip_values_that_are_not_ip_addresses(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    details = [_detail_of(1, F.T0, "a@harbor.example", ip="192.0.2.10"),
               _detail_of(2, F.T0 + 10, "b@harbor.example", ip="fe80::1%eth0"),
               _detail_of(3, F.T0 + 20, "c@harbor.example", ip="proxy for c@harbor.example"),
               _detail_of(4, F.T0 + 30, "d@harbor.example", ip="", protocol="SMTP <b>|x`")]
    details[3]["client_ip"] = ""
    F.write_pull(ev, "details", details)
    _lock(ev)
    _intake(root, "details.json")
    js, md = _report(root, "--shareable")
    top = js["email_logs"]["requests"]["sources"]["top"]
    classes = {x["client_ip"]: x["ip_class"] for x in top}
    assert classes["fe80::1%eth0"] == "not an IP address" and classes["proxy for <email>"] == "not an IP address"
    assert classes[""] == "not recorded"
    assert "c@harbor.example" not in md
    sj = json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text())
    ips = sj["email_logs"]["client_ips"]
    # one row for the IP address, one for the two values that are not IP addresses, one for the request without one
    assert ips["not_ip_values"] == 2 and ips["total"] == 3
    assert sorted((x["ip"], x["requests"]) for x in ips["top"]) == [
        ("(not recorded)", 1), ("192.0.2.10", 1), ("values that are not IP addresses (2)", 2)]
    assert {p["protocol"] for p in sj["email_logs"]["protocols"]} == {"HTTP", "other values"}
    smd = sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text()
    assert "fe80" not in smd and "proxy for" not in smd and "<b>" not in smd


def test_the_comparison_with_the_activity_exports_counts_only_time_an_export_covers(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=90, per_request=1, step=40)                    # 90 messages in 2026-10-06T00
    _csv(root, sc["rows"][:166], lo=F.T0, hi=F.T0 + 3600)                  # the export holds 83 of them
    early = F.scenario(requests=10, per_request=1, start=F.T0 - 50400, step=60, domain="other.example")
    for i, m in enumerate(early["messages"]):                               # 2026-10-05T10, which no export covers
        m["sg_message_id"] = f"E{i}.recvd-b.0"
    resp, bodies = _searches_of(sc["messages"], _windows(F.T0, F.T0 + 3600))
    r2, b2 = _searches_of(early["messages"], [(F.T0 - 50400, F.T0 - 46800)])
    F.write_pull(ev, "logs", resp + r2, bodies=bodies + b2)
    _lock(ev)
    _intake(root, "logs.json")
    js, md = _report(root)
    m = js["email_logs"]["activity_match"]
    assert m["state"] == "compared" and m["covered_hours"] == 1.0 and m["searched_hours"] == 2.0
    assert m["totals"] == {"inventory_messages": 90, "with_processed_record": 83, "in_email_logs_only": 7,
                           "in_activity_only": 0}
    assert any("7 of the 90 messages created in the time that both the searches and the activity exports" in h
               for h in js["headline"])
    hours = _table(_results(root) / "email_logs_activity_match.csv")
    assert [h["hour"] for h in hours] == ["2026-10-06T00:00:00Z"]
    days = {d["day"]: d for d in js["email_logs"]["inventory"]["days"]}
    assert days["2026-10-05"]["activity_processed_messages"] is None
    assert days["2026-10-06"]["activity_processed_messages"] == 83
    assert days["2026-10-06"]["activity_processed_are"] == "lower bound"
    assert days["2026-10-06"]["activity_covered_minutes"] == 60
    rec = md.split("### Email Logs inventory")[1]
    assert "| 2026-10-05 | 10 |" in rec and "n/a (no export covers the day)" in rec
    assert "≥ 83 (60 of 1,440 minutes covered completely)" in rec
    assert "that both every known view's searches and the activity exports cover completely" in rec


def test_no_comparison_when_no_export_covers_the_searched_time(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=3, per_request=1)
    _csv(root, sc["rows"], lo=F.T0 + 7200, hi=F.T0 + 10800)                 # an export of another hour
    resp, bodies = _searches_of(sc["messages"], [(F.T0, F.T0 + 900)])
    F.write_pull(ev, "logs", resp, bodies=bodies)
    _lock(ev)
    _intake(root, "logs.json")
    js, md = _report(root)
    m = js["email_logs"]["activity_match"]
    assert m["state"] == "not comparable" and "no activity export covers completely" in m["why"]
    assert not any("have no 'processed' record" in h for h in js["headline"])
    assert any("were not compared" in h for h in js["headline"])


def test_an_error_message_with_a_recipient_address_is_masked_everywhere(tmp_path, capsys):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=1, per_request=1)
    _csv(root, sc["rows"])
    # the second address lies across the place the kept text is cut at (200 characters)
    message = f"to_email jo@other.example is invalid; {'x' * 155} user0x0@harbor.example and jo (at) harbor.example"
    assert message.index("user0x0") < 200 < message.index("user0x0") + len("user0x0@harbor.example")
    F.write_pull(ev, "logs", [F.search_response(sc["messages"]), F.error_body(message)],
                 bodies=[F.search_body(F.T0, F.T0 + 900), F.search_body(F.T0 + 900, F.T0 + 1800)],
                 headers=[F.header_block(), F.header_block(400)])
    _lock(ev)
    capsys.readouterr()
    _intake(root, "logs.json")
    io = capsys.readouterr()
    e = json.loads((root / "case.json").read_text())["evidence"][-1]
    kept = e["failed_responses"][0]["error_message"]
    # the address is replaced before the text is cut: no part of it stays at the cut
    assert "<email>" in kept and "user0x0" not in kept and "harbor" not in kept
    for text in (io.out + io.err, (root / "case.json").read_text()):
        assert "user0x0@harbor.example" not in text and "user0x0" not in text.replace("user0x0@", "")
    js, md = _report(root, "--shareable")
    assert "user0x0" not in md.replace("user0x0@", "") and "user0x0@harbor.example" not in md
    assert js["email_logs"]["search_rows"][1]["state"] == "failed"
    assert "<email>" in js["email_logs"]["search_rows"][1]["error_message"]


def test_search_errors_are_escaped_in_the_markdown(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    msgs = [F.search_message(F.sg_message_id(1, 0), "a@harbor.example", F.T0)]
    hostile = "bad | cell `code` <script>alert(1)</script> [x](http://evil.example) \u202e reversed \u0007"
    F.write_pull(ev, "logs", [F.search_response(msgs), F.error_body(hostile)],
                 bodies=[F.search_body(F.T0, F.T0 + 900), F.search_body(F.T0 + 900, F.T0 + 1800)])
    _lock(ev)
    _intake(root, "logs.json")
    js, md = _report(root)
    row = next(x for x in md.splitlines() if x.startswith("| 1 | 2 |"))
    assert row.count("|") == 10 + 1                      # the pipe in the message opens no cell (9 columns)
    assert "\\|" in row and "`code`" not in row and "\u202e" not in md and "\u0007" not in md
    assert "failed (`bad \\| cell 'code' <script>" in row
    rows = _table(_results(root) / "email_logs_searches.csv")
    assert rows[1]["state"] == "failed" and "\u202e" not in rows[1]["error_message"]
    assert rows[0]["statuses"] == "(every status)"


def test_searches_csv_tells_every_status_from_no_status(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    contradictory = F.search_body(F.T0 + 1800, F.T0 + 2700, statuses=["delivered"], extra="status IN ('bounced')")
    F.write_pull(ev, "logs", [F.search_response([]), F.search_response([]), F.search_response([])],
                 bodies=[F.search_body(F.T0, F.T0 + 900), F.search_body(F.T0 + 900, F.T0 + 1800, statuses=["bounced"]),
                         contradictory])
    _lock(ev)
    _intake(root, "logs.json")
    js, _md = _report(root)
    rows = _table(_results(root) / "email_logs_searches.csv")
    assert [r["statuses"] for r in rows] == ["(every status)", "bounced", "(no status)"]
    assert js["email_logs"]["searches"]["no_status"] == 1
    assert "leave no status" in js["email_logs"]["search_rows"][2]["state"]
    parent = js["email_logs"]["views"][0]
    assert parent["covered_hours"] == 0.25 and len(parent["filtered_views"]) == 1    # the filtered search adds no cover


def test_lead_counts_are_whole_and_their_lists_say_how_many_are_shown(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=5, per_request=1, start=F.T0 + 3600)   # the sending window: 01:00:00 to 01:04:00
    _csv(root, sc["rows"], lo=F.T0 + 3600, hi=F.T0 + 7200)
    n = 230                                                    # more than MAX_LEADS
    details = [_detail_of(500, F.T0, "before@harbor.example", key="kOld")]
    details += [_detail_of(i, F.T0 + 3600 + i, f"r{i}@harbor.example", key="kOld", ip=f"203.0.113.{i}")
                for i in range(10, n + 10)]
    F.write_pull(ev, "details", details)
    _lock(ev)
    _intake(root, "details.json")
    js, md = _report(root, "--top", "5")
    leads = js["email_logs"]["requests"]["leads"]
    assert leads["new_client_ips_total"] == n and len(leads["new_client_ips"]) == leads["shown_at_most"] == 200
    assert any(f"{n} client IP(s) first send with an API key inside the sending window" in h for h in js["headline"])
    assert f"Showing 5 of {n}; all are in `email_logs_leads.csv`." in md
    rows = [r for r in _table(_results(root) / "email_logs_leads.csv") if r["lead"] == "new client IP for this key"]
    assert len(rows) == n
    src = js["email_logs"]["requests"]["sources"]
    assert src["total"] == n + 1 and len(src["top"]) == 5
    assert f"Showing 5 of {n + 1}; all are in `email_logs_request_sources.csv`." in md


def test_attribution_lists_say_how_many_more_there_are(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=8, per_request=1)
    _csv(root, sc["rows"])
    for i, d in enumerate(sc["details"]):                      # each message sent with a key of its own
        d["api_key_id"] = f"kKey{i}"
        d["events"][0]["api_key_id"] = f"kKey{i}"
    F.write_pull(ev, "details", sc["details"])
    _lock(ev)
    _intake(root, "details.json")
    js, md = _report(root, "--top", "3")
    att = js["email_logs"]["attribution"]
    assert att["state"] == "evaluated" and att["api_key_id_total"] == 8 and len(att["api_key_id"]) == 8
    assert "Showing 3 of 8 value(s); 5 more are in `email_logs_attribution.csv`." in md
    rows = _table(_results(root) / "email_logs_attribution.csv")
    assert len([r for r in rows if r["field"] == "api_key_id"]) == 8


def test_an_inverted_window_covers_nothing(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    F.write_pull(ev, "logs", [F.search_response([]), F.search_response([])],
                 bodies=[F.search_body(F.T0 + 36000, F.T0 + 32400), F.search_body(F.T0 + 39600, F.T0 + 43200)])
    _lock(ev)
    _intake(root, "logs.json")
    js, _md = _report(root)
    b = js["email_logs"]
    assert b["search_rows"][0]["state"].startswith("empty window") and not b["search_rows"][0]["complete"]
    parent = b["views"][0]
    assert parent["windows"] == [{"from_utc": "2026-10-06T11:00:00Z", "to_utc": "2026-10-06T12:00:00Z"}]
    assert parent["covered_hours"] == 1.0 and parent["gaps"] == [] and parent["other"] == 1
    assert b["searches"]["empty_window"] == 1 and b["searches"]["complete"] == 1


def test_a_limit_above_1000_or_not_understood(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    full = [F.search_message(f"M{i}.recvd-a.0", f"r{i}@harbor.example", F.T0 + i * 0.5) for i in range(1000)]
    few = [F.search_message(f"N{i}.recvd-a.0", f"s{i}@harbor.example", F.T0 + 900 + i) for i in range(10)]
    odd = [F.search_message(f"P{i}.recvd-a.0", f"t{i}@harbor.example", F.T0 + 1800 + i) for i in range(10)]
    bodies = [F.search_body(F.T0, F.T0 + 900, limit=5000), F.search_body(F.T0 + 900, F.T0 + 1800, limit=5000),
              dict(F.search_body(F.T0 + 1800, F.T0 + 2700), limit="1000")]
    F.write_pull(ev, "logs", [F.search_response(full), F.search_response(few), F.search_response(odd)],
                 bodies=bodies)
    _lock(ev)
    _intake(root, "logs.json")
    e = json.loads((root / "case.json").read_text())["evidence"][0]
    assert e["full_pages"] == 1 and e["limits_above_maximum"] == 2 and e["limits_not_understood"] == 1
    js, md = _report(root)
    rows = js["email_logs"]["search_rows"]
    assert rows[0]["full_page"] and rows[0]["state"].startswith("possibly truncated") and not rows[0]["complete"]
    assert rows[1]["complete"] and rows[1]["state"].startswith("complete; limit above the documented 1,000")
    assert not rows[2]["complete"] and "limit not understood" in rows[2]["state"]
    parent = js["email_logs"]["views"][0]
    assert parent["windows"] == [{"from_utc": "2026-10-06T00:15:00Z", "to_utc": "2026-10-06T00:30:00Z"}]
    assert [h["messages_are"] for h in js["email_logs"]["inventory"]["hours"]] == ["lower bound"]
    assert any("possibly truncated" in h for h in js["headline"])
    assert any("1 search(es) have a limit that is not a whole number" in h for h in js["headline"])
    assert js["email_logs"]["searches"]["limit_not_understood"] == 1
    assert "| not understood |" in md


def test_window_keys_unions_and_texts():
    from datetime import datetime

    from valkyrie_ir.sendgrid.emaillogs import windows as W
    t = lambda h, m=0: datetime(2026, 10, 6, h, m)   # noqa: E731
    a = (W.lo_key(t(0), True), W.hi_key(t(1), False))            # [00:00, 01:00)
    b = (W.lo_key(t(1), True), W.hi_key(t(2), True))             # [01:00, 02:00]
    c = (W.lo_key(t(2), False), W.hi_key(t(3), False))           # (02:00, 03:00): touches b, which includes 02:00
    d = (W.lo_key(t(5), False), W.hi_key(t(4), False))           # inverted: adds nothing
    u = W.union([c, a, d, b])
    assert u == [(W.lo_key(t(0), True), W.hi_key(t(3), False))] and W.seconds(u) == 3 * 3600
    assert W.covers_range(u, t(0), t(3)) and not W.covers_range(u, t(0), t(3, 1))
    assert W.overlaps(u, t(2, 59), t(4)) and not W.overlaps(u, t(3), t(4))
    assert W.intersect(u, [(W.lo_key(t(2, 30), True), W.hi_key(t(6), False))]) == [
        (W.lo_key(t(2, 30), True), W.hi_key(t(3), False))]
    assert W.rows(u) == [(t(0), True, t(3), False)]
    # a year before 1000 is written with four digits
    old = (W.lo_key(datetime(987, 1, 2, 3, 4, 5, 600), False), W.hi_key(datetime(987, 1, 3), True))
    assert W.lo_text(old[0]) == "0987-01-02T03:04:05.000600Z (excluded)"
    assert W.hi_text(old[1]) == "0987-01-03T00:00:00Z (included)"
