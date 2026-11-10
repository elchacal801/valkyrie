"""Checks across the SendGrid source types: recipients whose address has a quoted local part, through every kind of
evidence that names recipients; Stats days that state no sends while the evidence holds some; and wording that the
full and the shareable report share.

Fixtures: schema-derived, not captures. The activity CSV and JSON records use the Email Activity CSV column names
(tests/sg_emaillogs_fixtures.CSV_HEADER), the Event Webhook events and the Email Logs responses come from
tests/sg_emaillogs_fixtures.py (tsg_logs_v3.json), and the Stats API response has the documented GET /v3/stats
shape. Every value is invented: RFC 5737 addresses and .example domains.
"""

import contextlib
import csv
import io
import json
import re
from pathlib import Path

import pytest

from tests import sg_emaillogs_fixtures as F
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import privacy

T0 = F.T0
KEY, IP = "kA1b2C3d4", "192.0.2.10"
WINDOW = ["--requested-start", F.iso(T0), "--requested-end", F.iso(T0 + 3600), "--filter", "all"]
# Two recipients with a quoted local part (one with a space in it), and one plain one at another organization.
Q_SPACE = '"zq quoted.oddlocal"@victim-two.example'
Q_DOT = '"oddjohn.zqsmith"@victim-two.example'
PLAIN = "third.person@victim-nine.example"
NEEDLES = ("oddlocal", "zq quoted", "oddjohn", "zqsmith")


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = main([str(a) for a in argv])
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def new_case(tmp_path: Path, name: str = "case") -> Path:
    root = tmp_path / name
    assert run("case", "init", root)[0] == 0
    return root


def row(ts, mid, event, rcpt, subject="Invoice", frm="billing@sender.example", **kw) -> dict:
    d = {"processed": ts, "message_id": mid, "event": event, "api_key_id": KEY,
         "recv_message_id": mid.split(".")[0], "subject": subject, "from": frm, "email": rcpt, "originating_ip": IP,
         "outbound_ip": "", "outbound_ip_type": ""}
    d.update(kw)
    return d


def shareable_files(root: Path) -> list[Path]:
    """Every file of the case outside evidence/, the restricted folder, the store and the lock."""
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_file() and not (rel.startswith("evidence/") or "/restricted/" in rel or ".duckdb" in rel
                                or rel.endswith(".lock")):
            out.append(p)
    return out


def hits(root: Path, texts=(), needles=NEEDLES) -> dict:
    found = {}
    items = [(p.relative_to(root).as_posix(), p.read_bytes().decode("utf-8", "replace"))
             for p in shareable_files(root)] + list(texts)
    for name, text in items:
        low = text.lower()
        if name.endswith(".json"):
            with contextlib.suppress(ValueError):
                low += "\n" + json.dumps(json.loads(text), ensure_ascii=False).lower()
        for n in needles:
            if n in low:
                found.setdefault(name, []).append(n)
    return found


def _subjects() -> list[tuple[str, str]]:
    """(recipient, subject) pairs that name the quoted recipients in the subject."""
    return [(Q_SPACE, f"Hello {Q_SPACE} your invoice"),
            (Q_DOT, f"Hello {Q_DOT} your invoice"),
            (Q_DOT, "Dear oddjohn zqsmith, pay now"),
            (Q_DOT, "Notice for oddjohn.zqsmith@victim-two.example"),
            (PLAIN, "plain other")]


def _csv_case(root: Path) -> list:
    ev = root / "evidence"
    rows = [row(T0 + 1 + i, F.sg_message_id(i, 0), "processed", r, subject=s) for i, (r, s) in enumerate(_subjects())]
    rows.append(row(T0 + 50, F.sg_message_id(1, 0), "bounce", Q_DOT, subject="x"))
    F.write_csv(ev / "a.csv", rows)
    return [("intake", root, ev / "a.csv", "--source", "sendgrid-activity-csv", *WINDOW)]


def _json_case(root: Path) -> list:
    ev = root / "evidence"
    recs = [row(T0 + 1 + i, F.sg_message_id(i, 0), "processed", r, subject=s) for i, (r, s) in enumerate(_subjects())]
    recs.append(row(T0 + 50, F.sg_message_id(1, 0), "bounce", Q_DOT, subject="x",
                    reason=f"550 5.1.1 <{Q_DOT}>: user unknown oddjohn.zqsmith@victim-two.example"))
    (ev / "b.jsonl").write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    return [("intake", root, ev / "b.jsonl", "--source", "sendgrid-activity-json", *WINDOW)]


def _webhook_case(root: Path) -> list:
    ev = root / "evidence"
    evs = [F.event("processed", T0 + 1 + i, r, F.sg_message_id(i, 0), category=[s]) for i, (r, s) in
           enumerate(_subjects())]
    evs.append(F.event("bounce", T0 + 50, Q_DOT, F.sg_message_id(1, 0),
                       reason=f"550 5.1.1 <{Q_DOT}>: user unknown oddjohn.zqsmith@victim-two.example"))
    (ev / "wh.jsonl").write_text("".join(json.dumps(e) + "\n" for e in evs), encoding="utf-8")
    return [("intake", root, ev / "wh.jsonl", "--source", "sendgrid-webhook", "--webhook-id", "hook-1")]


def _emaillogs_case(root: Path) -> list:
    ev = root / "evidence" / "el"
    msgs, dets = [], []
    for i, (r, s) in enumerate(_subjects()):
        mid = F.sg_message_id(i, 0)
        msgs.append(F.search_message(mid, r, T0 + 1.5 + i, subject=s))
        dets.append(F.detail(mid, r, [F.received(i, T0 + 1 + i, client_ip=IP, recipient_count=1, api_key_id=KEY),
                                      F.event("processed", T0 + 1 + i, r, mid),
                                      F.event("bounce", T0 + 2 + i, r, mid,
                                              reason=f"550 5.1.1 <{r}>: user unknown")],
                             api_key_id=KEY, client_ip=IP, subject=s))
    F.write_pull(ev, "logs", [F.search_response(msgs)], bodies=[F.search_body(T0, T0 + 3600)],
                 headers=[F.header_block()])
    F.write_pull(ev, "details", dets, lines=[f"GET https://api.sendgrid.com/v3/logs/{d['sg_message_id']}"
                                             for d in dets], headers=[F.header_block() for _ in dets])
    return [("intake", root, ev / "logs.json", ev / "details.json", "--source", "sendgrid-email-logs")]


# ----- a quoted local part ---------------------------------------------------------------------------------------

def test_address_reads_a_quoted_local_part():
    assert privacy.address(Q_SPACE) == "zq quoted.oddlocal@victim-two.example"
    assert privacy.address(Q_DOT) == "oddjohn.zqsmith@victim-two.example"
    assert privacy.address('Name <"oddjohn.zqsmith"@Victim-Two.EXAMPLE.>') == "oddjohn.zqsmith@victim-two.example"
    assert privacy.address('"a\\"b"@x.example') == 'a"b@x.example'
    # a display name in quotes is not a local part
    assert privacy.address('"Boss" <ceo@victim-two.example>') == "ceo@victim-two.example"
    # no local part: not an address
    assert privacy.address("@victim-two.example") == ""
    assert privacy.address("<@victim-two.example>") == ""


def test_name_set_holds_no_key_without_a_local_part_and_knows_the_quoted_names():
    names = privacy.Names([(privacy.address(Q_SPACE), "victim-two.example", "victim-two.example", False),
                           (privacy.address(Q_DOT), "victim-two.example", "victim-two.example", False),
                           ("@victim-two.example", "victim-two.example", "victim-two.example", False)])
    assert names.keys == {"zq quoted.oddlocal@victim-two.example", "oddjohn.zqsmith@victim-two.example"}
    assert names.recipient_count == 2
    assert all(k.rpartition("@")[0] for k in names.keys)
    for form in ("oddjohn.zqsmith", "oddjohn zqsmith", "oddjohnzqsmith", "zq quoted oddlocal", "oddlocal"):
        assert any(form == f for fl in names.forms for f, _ in fl), form
    gate = names.gate()
    # the gate reads the address in its quoted and its plain form, and no role placeholder at the domain
    text = privacy.normalize(f'to {Q_DOT} now\nand oddjohn.zqsmith@victim-two.example\n<abuse>@victim-two.example\n'
                             f"and {Q_SPACE}")
    assert sorted(set(gate.address_lines(text))) == [1, 2, 4]
    assert privacy.redact(f"Hello {Q_SPACE} your invoice", names.keys) == "Hello <email> your invoice"
    assert privacy.redact(f"Hello {Q_DOT} your invoice") == "Hello <email> your invoice"


@pytest.mark.parametrize("build", [_csv_case, _json_case, _webhook_case, _emaillogs_case],
                         ids=["activity-csv", "activity-json", "webhook", "email-logs"])
def test_quoted_local_part_recipients_stay_out_of_every_shareable_output(tmp_path, build):
    root = new_case(tmp_path)
    said = []
    for cmd in build(root):
        rc, out, err = run(*cmd)
        assert rc in (0, 1), err
        said.append(("intake output", out + err))
    for extra in ((), ("--shareable",)):
        rc, out, err = run("sendgrid", "report", root, *extra)
        assert rc in (0, 1), err
        said.append(("report output", out + err))
    rc, out, err = run("sendgrid", "enrich-export", root)
    if build is not _webhook_case or rc in (0, 1):
        assert rc in (0, 1), err
    said.append(("enrich-export output", out + err))
    assert hits(root, said) == {}
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text(encoding="utf-8"))
    assert js["privacy"]["recipient_addresses_checked"] == 3
    rc, out, err = run("verify", root)
    assert rc == 0, out


# ----- statistics that state no send on a day the evidence holds sends on ---------------------------------------

def _stats(root: Path, days: dict) -> Path:
    p = root / "evidence" / "stats.json"
    p.write_text(json.dumps([{"date": d, "stats": [{"metrics": {"processed": n, "delivered": 0, "requests": n}}]}
                             for d, n in days.items()]), encoding="utf-8")
    return p


def _report(root: Path, *extra):
    rc, out, err = run("sendgrid", "report", root, *extra)
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text(encoding="utf-8")
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text(encoding="utf-8"))
    return rc, out + err, md, js


def test_a_day_the_statistics_state_no_send_on_while_the_exports_hold_sends_needs_attention(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + 60 * i, F.sg_message_id(i, 0), "processed", f"user{i}@harbor.example") for i in range(40)]
    F.write_csv(root / "evidence" / "a.csv", rows)
    day_window = ["--requested-start", F.iso(T0), "--requested-end", F.iso(T0 + 86400), "--filter", "all"]
    assert run("intake", root, root / "evidence" / "a.csv", "--source", "sendgrid-activity-csv", *day_window)[0] in (0, 1)
    assert run("intake", root, _stats(root, {F.day(T0): 0}), "--source", "sendgrid-stats-json")[0] in (0, 1)
    rc, said, md, js = _report(root, "--shareable")
    assert rc == 1
    want = f"SendGrid statistics: 0 messages processed on {F.day(T0)}, yet the exports hold 40 message(s)"
    items = [h for h in js["headline_items"] if h["text"].startswith(want)]
    assert len(items) == 1 and items[0]["attention"] is True
    assert want in said and want in md
    shared = sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text(encoding="utf-8")
    assert want in shared
    row10 = [r for r in js["reconciliation"]["rows"] if r["day"] == F.day(T0)][0]
    assert row10["stats_processed"] == 0 and row10["processed_delta"] == -40


def test_statistics_that_agree_with_the_exports_are_not_an_attention_item(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + 60 * i, F.sg_message_id(i, 0), "processed", f"user{i}@harbor.example") for i in range(40)]
    F.write_csv(root / "evidence" / "a.csv", rows)
    day_window = ["--requested-start", F.iso(T0), "--requested-end", F.iso(T0 + 86400), "--filter", "all"]
    assert run("intake", root, root / "evidence" / "a.csv", "--source", "sendgrid-activity-csv", *day_window)[0] in (0, 1)
    # the day after: 0 in the statistics and no send in the exports, which cover no part of it
    days = {F.day(T0): 40, F.day(T0 + 86400): 0}
    assert run("intake", root, _stats(root, days), "--source", "sendgrid-stats-json")[0] in (0, 1)
    rc, said, md, js = _report(root)
    assert not [h for h in js["headline_items"] if "statistics: 0 messages processed" in h["text"]]
    assert [h for h in js["headline_items"] if "40 messages processed" in h["text"] and not h["attention"]]


def test_a_day_no_export_covers_says_that_the_exports_hold_no_record_of_it(tmp_path):
    root = new_case(tmp_path)
    rows = [row(T0 + 60 * i, F.sg_message_id(i, 0), "processed", f"user{i}@harbor.example") for i in range(5)]
    F.write_csv(root / "evidence" / "a.csv", rows)
    assert run("intake", root, root / "evidence" / "a.csv", "--source", "sendgrid-activity-csv", *WINDOW)[0] in (0, 1)
    later = F.day(T0 + 5 * 86400)
    assert run("intake", root, _stats(root, {later: 1440}), "--source", "sendgrid-stats-json")[0] in (0, 1)
    rc, said, md, js = _report(root, "--shareable")
    want = (f"SendGrid statistics: 1,440 messages processed on {later}; no activity export covers this day, so the "
            f"exports hold no record of them")
    assert rc == 1 and want in md and "none of them is in the evidence" not in md
    shared = sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text(encoding="utf-8")
    assert want in shared and "none of them is in the evidence" not in shared


# ----- wording shared by the two reports -------------------------------------------------------------------------

def test_the_shareable_report_names_the_full_reports_sections():
    from valkyrie_ir.sendgrid import shareable
    f = ("Between A and B this export and evidence 2 both hold records; if they are copies, record and event counts "
         "in §4 to §8 are too high by up to 12.")
    got = shareable.full_report_sections(f)
    assert "§" not in got and "counts in the full report's sections 4 to 8 are too high by up to 12." in got
    assert shareable.full_report_sections("gaps are listed in §3.") == "gaps are listed in the full report."
    assert shareable.full_report_sections("see §10 for why") == "see the full report's section 10 for why"


def test_an_earliest_send_without_an_originating_ip_reads_not_in_this_record(tmp_path):
    root = new_case(tmp_path)
    ev = root / "evidence"
    with open(ev / "noip.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["processed", "message_id", "event", "subject", "from", "email"])
        for i in range(3):
            w.writerow([T0 + i, F.sg_message_id(i, 0), "processed", "Invoice", "billing@sender.example",
                        f"user{i}@harbor.example"])
    assert run("intake", root, ev / "noip.csv", "--source", "sendgrid-activity-csv", *WINDOW)[0] in (0, 1)
    rc, said, md, js = _report(root)
    earliest = md.split("The earliest sends", 1)[1].split("\n\n", 2)[1]
    assert earliest.count("n/a (not in this record)") == 3 and "*(empty)*" not in earliest


# ----- hooks the packs use ---------------------------------------------------------------------------------------

def test_a_pack_projection_may_take_the_store_connection():
    from valkyrie_ir.sendgrid import analyze
    assert analyze._takes_connection(lambda case: None) is False
    assert analyze._takes_connection(lambda case, con: None) is True
    assert analyze._takes_connection(lambda case, con=None: None) is True
    assert analyze._takes_connection(lambda *a: None) is True
    assert analyze._takes_connection(lambda case, *, top=1: None) is False


def test_annotating_a_configuration_files_collection_time_names_a_snapshot_spread_over_an_hour(tmp_path):
    from tests import sg_config_fixtures as fx
    root = new_case(tmp_path)
    files = fx.write_snapshot(root / "evidence" / "cfg", fx.Account(), "2026-10-06T15:00:00Z")[:2]
    for f in files:
        rc, _out, err = run("intake", root, f, "--source", "sendgrid-config", "--snapshot", "S1", "--collected-utc",
                            "2026-10-06T15:00:00Z")
        assert rc in (0, 1), err
    rc, _out, err = run("evidence", "annotate", root, 1, "--collected-utc", "2026-10-06T15:20:00Z")
    assert rc == 0 and "NOTE" not in err
    rc, _out, err = run("evidence", "annotate", root, 1, "--collected-utc", "2026-10-06T18:00:00Z")
    assert rc == 0 and err.startswith("NOTE: evidence 1: snapshot 'S1'") and "already holds evidence 2" in err
    assert "must be collected within" in err and "nothing was stored" not in err
    assert "The collection time is recorded as given." in err
