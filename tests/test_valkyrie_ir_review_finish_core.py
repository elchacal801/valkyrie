"""Regression tests for the core of valkyrie-ir: originating_ip values that are not IP addresses, values of the event
column, and Event Webhook event names and custom-argument key names, shown with the privacy module's masking; the
shareable report's first and last send and its totals line; values that hold a recipient address only when cut to the
length a report shows them at; outbound IP values that are not IP addresses; and the lookup that shows such values.

'show' printing the record as stored, intake date options outside the range of dates in UTC, and 'verify' when an
evidence, sidecar or output path has become a directory are tested in tests/test_valkyrie_ir_review_core.py.

Fixtures: schema-derived, not captures. The Email Logs responses come from tests/sg_emaillogs_fixtures.py
(tsg_logs_v3.json), the Event Webhook events from sg_emaillogs_fixtures.event (the event schemas Email Logs and the
Event Webhook share), the activity CSV rows from the Email Activity CSV column names (sg_emaillogs_fixtures.CSV_HEADER),
and the activity JSON records from the same column names, as in tests/test_valkyrie_ir_review_activity.py. Every value
is invented: RFC 5737 addresses, .example domains, IDs in the documented formats.
"""

import csv
import json
import re
from pathlib import Path

import duckdb
import pytest

from tests import sg_emaillogs_fixtures as F
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import analyze

OK = (0, 1)
T0 = F.T0                       # 2026-10-06T00:00:00Z
IP = "192.0.2.10"
RCPTS = [f"user{i}@harbor.example" for i in range(6)]
WITHHELD = "<withheld: holds a recipient address>"


# ----- helpers -----------------------------------------------------------------------------------------------------

def _case(tmp_path: Path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    (root / "evidence").mkdir(exist_ok=True)
    return root


def _row(i: int, ip: str = IP, ts: float | None = None, event: str = "processed") -> dict:
    return {"processed": T0 + i if ts is None else ts, "message_id": F.sg_message_id(i, 0), "event": event,
            "api_key_id": "kA1b2C3d4", "recv_message_id": F.recv_msgid(i), "subject": "Invoice",
            "from": "billing@sender.example", "email": RCPTS[i % len(RCPTS)], "originating_ip": ip,
            "outbound_ip": "", "outbound_ip_type": ""}


def _csv(root: Path, rows: list[dict], name: str = "activity.csv") -> int:
    p = F.write_csv(root / "evidence" / name, rows)
    p.chmod(0o444)
    return main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--filter", "all",
                 "--requested-start", F.iso(T0), "--requested-end", F.iso(T0 + 3600)])


def _webhook(root: Path, events: list[dict], name: str = "hook.jsonl") -> int:
    p = root / "evidence" / name
    p.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    p.chmod(0o444)
    return main(["intake", str(root), str(p), "--source", "sendgrid-webhook"])


def _details(root: Path, details: list[dict], name: str = "details") -> int:
    ev = root / "evidence"
    p = F.write_pull(ev, name, details, lines=[f"GET https://api.sendgrid.com/v3/logs/{d['sg_message_id']}"
                                                for d in details], headers=[F.header_block() for _ in details])
    for f in ev.glob(name + ".*"):
        f.chmod(0o444)
    return main(["intake", str(root), str(p), "--source", "sendgrid-email-logs"])


def _both_reports(root: Path) -> tuple[int, dict, str, dict, str]:
    """'sendgrid report --shareable' (it writes both reports): exit code, full JSON and Markdown, shareable JSON and
    Markdown."""
    rc = main(["sendgrid", "report", str(root), "--shareable"])
    out = []
    for pat in ("sendgrid-triage-*", "sendgrid-shareable-*"):
        out.append(json.loads(sorted((root / "reports").glob(pat + ".json"))[-1].read_text(encoding="utf-8")))
        out.append(sorted((root / "reports").glob(pat + ".md"))[-1].read_text(encoding="utf-8"))
    return (rc, *out)


def _outputs(root: Path) -> str:
    """Every report file and result table of the case, as one text."""
    files = sorted((root / "reports").glob("*")) + sorted((root / "analysis" / "valkyrie" / "results").rglob("*.csv"))
    return "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in files if p.is_file())


def _table(root: Path, name: str) -> list[dict]:
    path = sorted((root / "analysis" / "valkyrie" / "results").glob(f"sendgrid-2*/{name}"))[-1]
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def _section(md: str, n: int) -> str:
    return md.split(f"\n## {n}. ", 1)[1].split("\n## ", 1)[0]


# ----- 1. originating_ip values that are not IP addresses -------------------------------------------------------------

WRITTEN_OUT = ["edge user1<at>harbor<dot>example", "edge user1&commat;harbor.example", "user1 (at) harbor (dot) example",
               "edge user1%40harbor.example", "user1&#64;harbor.example"]


@pytest.mark.parametrize("value", WRITTEN_OUT)
def test_a_recipient_address_written_out_in_an_originating_ip_does_not_refuse_the_reports(tmp_path, value):
    """Regression: the SQL macro that showed such a value missed the written-out forms the privacy module reads, the
    value went into originating_ips.csv as written, and the privacy gate refused both reports (exit 3)."""
    root = _case(tmp_path)
    assert _csv(root, [_row(0), _row(1, ip=value), _row(2)]) in OK
    rc, js, md, sjs, smd = _both_reports(root)
    assert rc in OK
    shown = [r["ip"] for r in _table(root, "originating_ips.csv")]
    assert IP in shown and len(shown) == 2
    other = next(v for v in shown if v != IP)
    assert "<email>" in other or other == WITHHELD
    text = _outputs(root)
    assert "user1" not in text and value not in text
    # the shareable report counts the value in one row and never shows it
    assert "values that are not IP addresses (1)" in smd


def test_other_e_mail_like_text_in_an_originating_ip_is_shown_as_email(tmp_path):
    root = _case(tmp_path)
    assert _csv(root, [_row(0), _row(1, ip="ops<at>attacker-mail<dot>example"), _row(2, ip="fe80::1%eth0")]) in OK
    rc, js, md, sjs, smd = _both_reports(root)
    assert rc in OK
    shown = sorted(r["ip"] for r in _table(root, "originating_ips.csv"))
    assert shown == [IP, "<email>", "fe80::1%eth0"]
    assert "attacker-mail" not in _outputs(root)
    classes = {r["ip"]: r["ip_class"] for r in js["summary"]["inventories"]["originating_ips"]["top"]}
    assert classes["<email>"] == classes["fe80::1%eth0"] == "not an IP address"


def test_a_detail_s_client_ip_that_is_not_an_ip_address_is_masked_the_same_way(tmp_path):
    """An Email Logs message detail's client_ip is the originating_ip of its events."""
    root = _case(tmp_path)
    ips = [IP, "edge-proxy user1<at>harbor<dot>example", "ops<at>relay<dot>example"]
    details = [F.detail(F.sg_message_id(i, 0), RCPTS[i],
                        [F.received(i, T0 + i, client_ip=ip), F.event("processed", T0 + i, RCPTS[i],
                                                                      F.sg_message_id(i, 0))], client_ip=ip)
               for i, ip in enumerate(ips)]
    assert _details(root, details) in OK
    rc, js, md, sjs, smd = _both_reports(root)
    assert rc in OK
    assert sorted(r["ip"] for r in _table(root, "originating_ips.csv")) == [IP, "<email>", "edge-proxy <email>"]
    assert js["summary"]["citations"]["last_processed"]["originating_ip"] == "<email>"
    text = _outputs(root)
    assert "user1" not in text and "<at>" not in text


# ----- 2. values of the event column, Event Webhook event names and key names ----------------------------------------

@pytest.mark.parametrize("event", ["user1@harbor.example", "ping user1<at>harbor<dot>example"])
def test_an_event_value_that_is_a_recipient_address_does_not_refuse_the_reports(tmp_path, event):
    """Regression: the event column was written to events.csv as it is, so an event value equal to a recipient
    address made the privacy gate refuse the whole report."""
    root = _case(tmp_path)
    assert _csv(root, [_row(0), _row(1), _row(2, event=event)]) in OK
    rc, js, md, sjs, smd = _both_reports(root)
    assert rc in OK
    events = {r["event"]: r["records"] for r in _table(root, "events.csv")}
    assert events["processed"] == "2" and len(events) == 2
    other = next(k for k in events if k != "processed")
    assert "<email>" in other and events[other] == "1"
    assert [e["event"] for e in js["summary"]["events"]] == ["processed", other]
    # the coverage table of §3 groups by the same shown value
    pop = [f["event"] for c in js["coverage"] for f in c["field_population"]]
    assert sorted(pop) == sorted(["processed", other])
    assert "user1" not in _outputs(root)


def test_webhook_event_names_and_key_names_that_hold_an_address(tmp_path):
    root = _case(tmp_path)
    events = [F.event("processed", T0, RCPTS[0], F.sg_message_id(0, 0)),
              dict(F.event("processed", T0 + 1, RCPTS[1], F.sg_message_id(1, 0)), **{"user1<at>harbor<dot>example": "x"}),
              dict(F.event("processed", T0 + 2, RCPTS[2], F.sg_message_id(2, 0)), event="user1@harbor.example"),
              dict(F.event("processed", T0 + 3, RCPTS[3], F.sg_message_id(3, 0)), event="relay<at>mailer<dot>example")]
    assert _webhook(root, events) in OK
    rc, js, md, sjs, smd = _both_reports(root)
    assert rc in OK
    assert {r["event"] for r in _table(root, "events.csv")} == {"processed", "<email>"}
    text = _outputs(root)
    assert "user1" not in text and "<at>" not in text and "mailer" not in text


def test_known_event_names_and_plain_addresses_are_shown_as_they_are(tmp_path):
    root = _case(tmp_path)
    rows = [_row(0), _row(1, event="delivered"), _row(2, event="group_unsubscribe"), _row(3, ip="2001:db8::7")]
    assert _csv(root, rows) in OK
    rc, js, md, sjs, smd = _both_reports(root)
    assert rc in OK
    assert {r["event"] for r in _table(root, "events.csv")} == {"processed", "delivered", "group_unsubscribe"}
    assert {r["ip"] for r in _table(root, "originating_ips.csv")} == {IP, "2001:db8::7"}
    assert WITHHELD not in _outputs(root) and "<email>" not in "".join(
        r["ip"] for r in _table(root, "originating_ips.csv"))


# ----- 3. a value that shows a recipient address only when cut to its shown length --------------------------------------

JO = "jo@harbor.example"       # a recipient whose 2-character mailbox name is not masked on its own


def _cut_value(n: int) -> str:
    """A text whose first ``n`` characters end right after a recipient's address written 'name at domain', followed
    by more of the domain: as a whole it names 'harbor.examples' (no recipient's domain, and no e-mail-like token),
    cut at ``n`` it reads 'jo at harbor.example'."""
    addr = "jo at harbor.example"
    return ("x" * max(n - len(addr) - 1, 0) + " " + addr)[-n:] + "s and more text"


def _cut_case(tmp_path: Path, field: str, n: int) -> Path:
    value = _cut_value(n)
    assert len(value) > n and value[:n].endswith("jo at harbor.example")
    root = _case(tmp_path)
    row = _row(1, event="delivered") if field == "outbound_ip_type" else _row(1)
    if field == "outbound_ip_type":
        row.update(outbound_ip="198.51.100.25", outbound_ip_type=value)
    elif field == "event":
        row["event"] = value
    else:
        row[field] = value
    jo = _row(2)
    jo["email"] = JO
    assert _csv(root, [_row(0), row, jo]) in OK
    return root


@pytest.mark.parametrize("field,n", [("originating_ip", 45), ("event", 40), ("event", 30), ("outbound_ip_type", 20)])
def test_a_value_that_shows_a_recipient_address_when_cut_is_withheld(tmp_path, field, n):
    """Regression: only the cuts at 60, 80, 120 and 200 characters were checked, so a value the Markdown report cuts
    at 45, 40, 30 or 20 characters right after a recipient's domain made the gate refuse both reports."""
    root = _cut_case(tmp_path, field, n)
    rc, js, md, sjs, smd = _both_reports(root)
    assert rc in OK
    text = _outputs(root)
    assert "jo at harbor.example" not in text and WITHHELD in text


def test_the_lengths_checked_before_missed_a_cut_at_45(tmp_path, monkeypatch):
    """The same value with only the lengths checked before: the value is not withheld and the gate refuses the report
    (exit 3). It shows that the test above depends on the list of lengths."""
    monkeypatch.setattr(analyze, "SHOWN_CUTS", (60, 80, 120, 200))
    root = _cut_case(tmp_path, "originating_ip", 45)
    assert main(["sendgrid", "report", str(root)]) == 3


def test_every_length_the_report_modules_cut_text_at_is_checked():
    """SHOWN_CUTS lists every literal length the report modules pass to clean, code and the prose helpers."""
    src = Path(analyze.__file__).parent
    found = set()
    for path in list(src.glob("*.py")) + list(src.glob("*/*.py")):
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r"\b(?:code|clean|_prose|defang)\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*,\s*(\d+)\)", text):
            found.add(int(m.group(1)))
    assert found, "the report modules cut shown text at literal lengths"
    assert found <= set(analyze.SHOWN_CUTS), sorted(found - set(analyze.SHOWN_CUTS))


# ----- 4. outbound IP values ------------------------------------------------------------------------------------------

def test_outbound_ip_values_that_are_not_ip_addresses_are_masked(tmp_path):
    """Regression: outbound_ip and outbound_ip_type were printed as written, and a recipient address written out in
    one made the privacy gate refuse both reports."""
    root = _case(tmp_path)
    a = _row(1, event="delivered")
    a.update(outbound_ip="user1<at>harbor<dot>example", outbound_ip_type="dedicated user2&commat;harbor.example")
    b = _row(2, event="delivered")
    b.update(outbound_ip="198.51.100.25", outbound_ip_type="dedicated")
    assert _csv(root, [_row(0), a, b]) in OK
    rc, js, md, sjs, smd = _both_reports(root)
    assert rc in OK
    rows = sorted((r["ip"], r["ip_type"]) for r in _table(root, "outbound_ips.csv"))
    assert rows == [("198.51.100.25", "dedicated"), ("<email>", "dedicated <email>")]
    text = _outputs(root)
    assert "user1" not in text and "user2" not in text


# ----- 5. the lookup ----------------------------------------------------------------------------------------------------

def test_a_value_the_lookup_does_not_hold_is_withheld_never_shown_as_written():
    con = duckdb.connect()
    con.execute("CREATE TEMP TABLE vk_ip_shown (raw VARCHAR, shown VARCHAR)")
    con.execute("INSERT INTO vk_ip_shown VALUES ('host a', 'host a'), ('x<at>y<dot>example', '<email>')")
    con.execute("CREATE TEMP TABLE t (v VARCHAR)")
    con.execute("INSERT INTO t VALUES ('192.0.2.1'), ('host a'), ('x<at>y<dot>example'), ('not in the lookup'), "
                "(''), (NULL)")
    got = con.execute(f"SELECT v, {analyze.ip_shown_sql('v')} FROM t ORDER BY v NULLS LAST").fetchall()
    assert dict(got) == {"192.0.2.1": "192.0.2.1", "host a": "host a", "x<at>y<dot>example": "<email>",
                         "not in the lookup": WITHHELD, "": "", None: None}
    # grouped by the shown value, as the inventories are
    n = con.execute(f"SELECT {analyze.ip_shown_sql('v')} AS s, count(*) FROM t GROUP BY 1 ORDER BY 1").fetchall()
    assert len(n) == 6


# ----- 6. the shareable report's first and last send and its totals line -----------------------------------------------

def test_the_shareable_first_send_reads_not_in_this_evidence_for_webhook_events(tmp_path):
    """Regression: the first and last send read '(empty)' when the evidence has no originating IP field."""
    root = _case(tmp_path)
    assert _webhook(root, [F.event("processed", T0 + i, RCPTS[i], F.sg_message_id(i, 0)) for i in range(3)]) in OK
    rc, js, md, sjs, smd = _both_reports(root)
    assert rc in OK
    totals = _section(smd, 3)
    assert f"- First send: {F.iso(T0)} from n/a (not in this evidence)." in totals
    assert f"- Last send: {F.iso(T0 + 2)} from n/a (not in this evidence)." in totals
    assert "(empty)" not in totals
    assert sjs["first_send"]["originating_ip"] is None and not sjs["first_send"]["originating_ip_not_in_record"]


def test_the_shareable_first_send_says_when_the_record_holds_no_value(tmp_path):
    """An activity export in JSON whose first record lacks the originating_ip key the others have."""
    root = _case(tmp_path)
    recs = [_row(i) for i in range(3)]
    del recs[0]["originating_ip"]
    p = root / "evidence" / "support.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-json", "--filter", "all",
                 "--requested-start", F.iso(T0), "--requested-end", F.iso(T0 + 3600)]) in OK
    rc, js, md, sjs, smd = _both_reports(root)
    assert rc in OK
    totals = _section(smd, 3)
    assert f"- First send: {F.iso(T0)} from n/a (this record holds no originating_ip value)." in totals
    assert f"- Last send: {F.iso(T0 + 2)} from `{IP}`." in totals
    assert sjs["first_send"]["originating_ip_not_in_record"] is True


def test_the_shareable_totals_line_counts_the_records_without_a_usable_timestamp(tmp_path):
    """Regression: the shareable totals line left out the records without a usable timestamp, which the full report
    counts."""
    root = _case(tmp_path)
    events = [F.event("processed", T0 + i, RCPTS[i], F.sg_message_id(i, 0)) for i in range(3)]
    events.append(dict(F.event("processed", T0 + 3, RCPTS[3], F.sg_message_id(3, 0)), timestamp="not a time"))
    assert _webhook(root, events) in OK
    rc, js, md, sjs, smd = _both_reports(root)
    assert rc in OK
    assert js["summary"]["totals"]["records_without_time"] == 1
    assert ("- Records analyzed (after removing duplicates across exports): 4; without a usable timestamp: 1."
            in _section(smd, 3))
    assert sjs["totals"]["records_without_time"] == 1
    assert "without a usable timestamp: 1" in _section(md, 4)
