"""Tests for recipient privacy (normalisation, the recipient name set, masking by lookup, the privacy gate) and for
the fourth review's grouping, n/a and enrichment findings.

All inputs are SYNTHETIC: activity CSVs are built inline in the documented Email Activity column order (none is a
capture of real SendGrid output), the addresses use reserved example domains or made-up names, and model answers
come from a fake HTTP server on 127.0.0.1 in this file, never from a real model.
"""

import csv
import json
import random
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import privacy  # noqa: E402

HEADER = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "credential_id", "subject", "from",
          "email", "asm_group_id", "template_id", "originating_ip", "reason", "outbound_ip", "outbound_ip_type", "mx",
          "attempt", "url"]
T0 = 1759795200  # 2025-10-07T00:00:00Z
OK = (0, 1)


def ev(ts, n, event, email, subject, sender, url="", reason=""):
    """One SYNTHETIC activity row."""
    return [str(ts), f"r{n // 10:05d}.f{n:06d}.0", event, "", f"r{n // 10:05d}", "", subject, sender, email, "", "",
            "203.0.113.9" if event == "processed" else "", reason, "", "", "", "", url]


def msg_rows(groups, start=0, t0=T0):
    """SYNTHETIC rows: a 'processed' and a 'delivered' record per message. Each group is (sender, subject,
    recipients); sender and subject may be functions of the recipient address."""
    rows, n = [], start
    for sender, subject, rcpts in groups:
        for r in rcpts:
            s = sender(r) if callable(sender) else sender
            subj = subject(r) if callable(subject) else subject
            rows.append(ev(t0 + n * 7, n, "processed", r, subj, s))
            rows.append(ev(t0 + n * 7 + 2, n, "delivered", r, subj, s))
            n += 1
    return rows


def write_csv(path: Path, rows, header=HEADER) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    return path


def new_case(tmp_path, files, name="case", extra=()) -> Path:
    """files: [(file name, rows, header)], each intaken as its own export."""
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    for fn, rows, header in files:
        src = write_csv(root / "evidence" / fn, rows, header)
        assert main(["intake", str(root), str(src), "--source", "sendgrid-activity-csv", "--filter", "t",
                     *extra]) in OK
    return root


def one_case(tmp_path, rows, name="case", header=HEADER) -> Path:
    return new_case(tmp_path, [("activity.csv", rows, header)], name)


def report(root) -> tuple[dict, str]:
    assert main(["sendgrid", "report", str(root)]) in OK
    js = sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1]
    return json.loads(js.read_text(encoding="utf-8")), js.with_suffix(".md").read_text(encoding="utf-8")


def results(root) -> Path:
    return sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-*"))[-1]


def read(path: Path) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def export(root, *args) -> Path:
    assert main(["sendgrid", "enrich-export", str(root), *args]) in OK
    return sorted((root / "analysis" / "valkyrie" / "enrichment").glob("export-*"))[-1]


def shareable(root) -> str:
    """Every shareable output (reports, results CSVs, enrichment exports and transcripts), NFKC and lower case, with
    JSON escapes decoded."""
    parts = []
    for p in list((root / "reports").glob("*")) + list((root / "analysis" / "valkyrie" / "results").glob("*/*")) + \
            list((root / "analysis" / "valkyrie" / "enrichment").glob("export-*/*.*")) + \
            list((root / "analysis" / "valkyrie" / "enrichment").glob("export-*/llm-*/*")):
        if p.is_file():
            t = p.read_text(encoding="utf-8")
            if p.suffix in (".json", ".jsonl"):
                t = "\n".join(json.dumps(json.loads(x), ensure_ascii=False) for x in
                              ([t] if p.suffix == ".json" else t.splitlines()) if x.strip())
            parts.append(t)
    return privacy.normalise("\n".join(parts))


def leaked(text: str, names) -> list[str]:
    """Names found in ``text`` as a word (letters or digits on neither side)."""
    return [n for n in names if re.search(r"(?<![a-z0-9])" + re.escape(n) + r"(?![a-z0-9])", text)]


def camps(js) -> list[dict]:
    return js["targeting"]["campaigns"]["top"]


class FakeModel(BaseHTTPRequestHandler):
    """An OpenAI-compatible endpoint on 127.0.0.1 that answers every row and records what it was sent."""
    seen: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        FakeModel.seen.append(body)
        user = body["messages"][1]["content"]
        rows = json.loads(user.split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
        answers = [{"key": r["key"], "language": "English", "translation_en": "t", "intent": "credential phishing",
                    "impersonated_brand": "", "theme": "x", "confidence": "low", "notes": ""} if "template" in r else
                   {"key": r["key"], "organisation": "O", "description": "d", "sector": "other", "hq_country": "",
                    "confidence": "low", "notes": ""} for r in rows]
        data = json.dumps({"choices": [{"message": {"content": json.dumps({"answers": answers})}}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def fake_model():
    FakeModel.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def run_model(root, url, monkeypatch, exp=None) -> int:
    exp = exp or export(root)
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", "sk-test-placeholder")
    return main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                 url + "/v1", "--model", "m"])


def sent() -> str:
    """The question rows the fake model was sent (the fixed instructions left out), normalised."""
    rows = []
    for body in FakeModel.seen:
        user = body["messages"][-1]["content"]
        rows += json.loads(user.split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
    return privacy.normalise(json.dumps(rows, ensure_ascii=False))


# ----- the privacy module on its own ------------------------------------------------------------------------------

def names_of(*addrs, consumer=()):
    recs = []
    for a in addrs:
        k = privacy.address(a)
        d = k.rpartition("@")[2]
        recs.append((k, d, d, d in consumer))
    return privacy.Names(recs)


def test_normalisation_folds_width_case_and_invisible_characters():
    assert privacy.normalise("ＡＮＮＡ​.K­") == "anna.k"
    assert privacy.fold("José  Núñez") == "jose nunez"
    assert privacy.address("Chief <CEO.Person@Victim-Corp.example.>") == "ceo.person@victim-corp.example"
    assert privacy.address("kim (at) corp.example") == "kim@corp.example"
    assert privacy.address("mailto:ａｎｎａ＠пример.рф") == "anna@xn--e1afmkfd.xn--p1ai"
    assert privacy.address("a@b@c.example") == ""
    assert privacy.bkey("anna+news@x.example") == "anna@x.example"


def test_name_set_holds_mailbox_names_tagless_and_joined_forms_and_keeps_pieces_apart():
    forms = dict(privacy.name_forms("tina.turner+hr"))
    assert forms["tina.turner+hr"] == "m" and forms["tina.turner"] == "m"
    assert forms["tina turner hr"] == "j" and forms["tinaturnerhr"] == "c"
    assert forms["tina"] == forms["turner"] == "p"
    n = names_of("tina.turner+hr@x.example", "jd@g-corp.example")
    assert "tina.turner" in n.glob and "tina" not in n.glob and "jd" not in n.glob   # pieces and 1-2 chars: not global


def test_masking_by_lookup_is_the_same_in_every_text_whatever_the_spelling():
    n = names_of("amyqzw@a0-corp.example", "ivyqzw+shop@c0-corp.example", "tinaqz.turnerqz@e0-corp.example",
                 "jd@g-corp.example", "384756291@qq.com", "anna.k@corp0.example", "ab@x-t.example",
                 "jose.lopez@empresa-x.es", consumer=("qq.com",))
    m = lambda s, **kw: n.mask(s, **kw)[0]   # noqa: E731
    assert m("Hello amyqzw, your mailbox is full") == "Hello <rcpt-mailbox>, your mailbox is full"
    assert m("voicemail-amyqzw") == "voicemail-<rcpt-mailbox>"
    assert m("Hello ivyqzw") == "Hello <rcpt-mailbox>"                          # without its +tag
    assert m("Hello ａｍｙｑｚｗ") == "Hello <rcpt-mailbox>"                       # full width
    assert m("Hello an​na.k, your mail­box is full") == "Hello <rcpt-mailbox>, your mailbox is full"
    assert m("Hi a͏nna.k") == "Hi <rcpt-mailbox>"
    assert m("好友384756291给您发送了文件") == "好友<rcpt-mailbox>给您发送了文件"
    assert m("Dear Tinaqz Turnerqz") == "Dear <rcpt-name> <rcpt-name>"           # the joined name, anywhere
    assert m("Dear Tinaqz") == "Dear Tinaqz"                                      # a piece: only in own records ...
    assert m("Dear Tinaqz", own=[2]) == "Dear <rcpt-name>"
    assert m("Dear Tinaqz, your e0-corp.example account") == "Dear <rcpt-name>, your e0-corp.example account"
    assert m("jd shared a file") == "jd shared a file"                            # 2 characters: not anywhere ...
    assert m("jd shared a file", orgs=["g-corp.example"]) == "<rcpt-mailbox> shared a file"   # ... but colleagues
    assert m("Hello ab, your mail.x-t.example mailbox") == "Hello <rcpt-mailbox>, your mail.x-t.example mailbox"
    assert m("José, su factura", own=[7]) == "<rcpt-name>, su factura"            # accents
    assert m("noreplyamyqzw", own=[0]) == "noreply<rcpt-mailbox>"                 # glued, in its own record
    assert m("Reply to amyqzw at a0-corp.example") == "Reply to <email>"
    assert m("contact x@y.example") == "contact <email>"
    hits: dict = {}
    n.mask("Hello jd", own=[3], hits=hits)
    assert hits == {3: "m"}


def test_gate_refuses_addresses_masks_names_and_leaves_tool_words_and_domains(tmp_path):
    n = names_of("amyqzw@a0-corp.example", "support@help.example", "kimqzw.lee@victim-k.example")
    n.add_exempt(["amyqzw-mail.example"])
    gate = n.gate()
    md = tmp_path / "r.md"
    md.write_text("# Report\n\nsupport and Mail host for `amyqzw-mail.example`\n`Hello amyqzw`\n", encoding="utf-8")
    js = tmp_path / "r.json"
    js.write_text(json.dumps({"amyqzw_key": ["x", "Hello ａｍｙｑｚｗ"]}, indent=2, ensure_ascii=True) + "\n")
    assert gate.check(None, [md, js], "report") == {str(md): 1, str(js): 1}
    assert md.read_text(encoding="utf-8").splitlines()[-1] == "`Hello <rcpt-mailbox>`"
    assert "support and Mail host for `amyqzw-mail.example`" in md.read_text(encoding="utf-8")
    assert json.loads(js.read_text()) == {"amyqzw_key": ["x", "Hello <rcpt-mailbox>"]}   # keys are not read
    for leak in ("to: KIMQZW.LEE@victim-k.example.", "kimqzw.lee (at) victim-k [dot] example",
                 "kimqzw.lee%40victim-k.example", "kimqzw.lee at victim-k.example", "kimqzw.lee＠victim-k．example",
                 "kimqzw.lee@victim-k[.]example"):
        a = tmp_path / "a.csv"
        b = tmp_path / "b.csv"
        a.write_text("x\n1\n", encoding="utf-8")
        b.write_text(f"h\nok\n{leak}\n", encoding="utf-8")
        with pytest.raises(privacy.PrivacyError) as e:
            gate.check(None, [a, b], "report")
        assert "b.csv line 3" in str(e.value) and "kimqzw" not in str(e.value), leak
        assert not a.exists() and not b.exists()
    rows, masked = gate.screen_rows([{"key": "k", "subject": "Hi amyqzw"}], ["key", "subject"], "subjects.csv")
    assert rows[0]["subject"] == "Hi <rcpt-mailbox>" and masked == 1
    with pytest.raises(privacy.PrivacyError) as e:
        gate.screen_rows([{"key": "k", "sender": "x"}, {"key": "k2", "sender": "amyqzw@a0-corp.example"}],
                         ["sender"], "subjects.csv")
    assert "subjects.csv line 3" in str(e.value) and "amyqzw" not in str(e.value)


# ----- privacy findings, end to end --------------------------------------------------------------------------------

def test_from_local_parts_holding_a_recipient_name_are_masked_and_grouped(tmp_path, fake_model, monkeypatch):
    # Findings 1, 2 and 10: 'voicemail-<name>@', 'noreply+<name>@', '<name>-docs@', 'noreply.<name>@' and a From
    # equal to a plus-addressed recipient's mailbox name were shown, and reached the model.
    lp = lambda r: r.split("@")[0]   # noqa: E731
    vm = ["amyqzw@a0-corp.example", "benqzw@a1-corp.example"]
    pre = ["jsmithqz@corp1.example", "mleeqz@corp2.example", "anna.kqz@corp4.example"]
    rows = msg_rows([(lambda r: f"voicemail-{lp(r)}@vm-c.example", "New voicemail", vm * 3),
                     (lambda r: f"voicemail-{lp(r)}@vm-a.example", "Voicemail", ["cleoqz@a2-corp.example"]),
                     (lambda r: f"noreply+{lp(r)}@vm-b.example", "Notice", ["eliqzw@a3-corp.example"]),
                     (lambda r: f"{lp(r)}-docs@share-x.example", "A document was shared with you", pre),
                     (lambda r: f"noreply.{lp(r)}@notify-y.example", "A document was shared with you", pre),
                     ("patqzw@secure-c.example", "Security alert", ["patqzw+x@c1-corp.example"]),
                     ("xenqzw via Docs <docs@share-z.example>", "Shared", ["xenqzw+a@c2-corp.example"])])
    root = one_case(tmp_path, rows)
    js, md = report(root)
    vc = [c for c in camps(js) if c["template"] == "new voicemail"]
    assert len(vc) == 1 and vc[0]["sender"] == "voicemail-<rcpt-mailbox>@vm-c.example" and vc[0]["units"] == 6
    senders = {r["from_addr"] for r in read(results(root) / "senders.csv")}
    assert {"voicemail-<rcpt-mailbox>@vm-a.example", "noreply+<rcpt-mailbox>@vm-b.example",
            "<rcpt-mailbox>-docs@share-x.example", "noreply.<rcpt-mailbox>@notify-y.example",
            "<rcpt-mailbox>@secure-c.example"} <= senders, senders
    assert run_model(root, fake_model, monkeypatch) == 0
    names = ["amyqzw", "benqzw", "cleoqz", "eliqzw", "jsmithqz", "mleeqz", "anna.kqz", "patqzw", "xenqzw"]
    assert leaked(shareable(root), names) == [] and leaked(sent(), names) == []
    # The restricted export lists every From address as it is, next to the form the reports show.
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    out = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    listed = {r["from_address"]: r["shown_as"] for r in read(out / "senders.csv")}
    assert listed["voicemail-amyqzw@vm-c.example"] == "voicemail-<rcpt-mailbox>@vm-c.example"


def test_plus_addressed_recipients_are_masked_without_their_tag(tmp_path):
    # Finding 2: the mailbox name without the +tag was masked nowhere.
    rows = msg_rows([("it@quota.example", lambda r: f"Hello {r.split('+')[0]}, your mailbox is full",
                      ["ivyqzw+shop@c0-corp.example", "ollyqz+news@c3-corp.example"])])
    rows.append(ev(T0 + 999, 999, "bounce", "mayqzw+news@c4-corp.example", "Hi", "x@y.example",
                   reason="550 5.1.1 mayqzw... User unknown"))
    rows.append(ev(T0 + 1000, 1000, "click", "vicqzw+t@c5-corp.example", "Hi", "x@y.example",
                   url="https://vicqzw.login-i.example/x"))
    root = one_case(tmp_path, rows)
    js, md = report(root)
    assert [c["template"] for c in camps(js) if c["template"].startswith("hello")] == \
        ["hello <rcpt-mailbox>, your mailbox is full"]
    reasons = {r["reason"] for r in js["summary"]["inventories"]["reasons"]["top"]}
    hosts = {r["url_domain"] for r in js["summary"]["inventories"]["link_domains"]["top"]}
    assert reasons == {"550 5.1.1 <rcpt-mailbox>... User unknown"} and hosts == {"<rcpt-mailbox>.login-i.example"}
    assert leaked(shareable(root), ["ivyqzw", "ollyqz", "mayqzw", "vicqzw"]) == []


def test_first_last_names_and_colleague_short_and_numeric_names_are_masked(tmp_path, fake_model, monkeypatch):
    # Findings 3, 4 and 5: 'Dear First Last, your <domain> ...' in §6; a colleague's 2-letter, role, common-word or
    # numeric mailbox name; a vendor's mailbox name in a lure to other organisations.
    tt = [f"{f}.{l}@e0-corp.example" for f, l in (("tinaqz", "turnerqz"), ("omarqz", "pikeqz"))]
    staff = ["jd@g-corp.example", "mark@g-corp.example", "info@g-corp.example", "zoeqzw@g-corp.example"]
    qq = ["384756291@qq.com", "57713@qq.com", "88812345@qq.com"]
    rows = msg_rows([
        ("hr@hr-x.example", lambda r: "Dear {} {}, your e0-corp.example password expires".format(
            *[x.capitalize() for x in r.split("@")[0].split(".")]), tt),
        ("files@share-g.example", lambda r: f"{staff[(staff.index(r) + 1) % 4].split('@')[0]} has shared a file with "
                                            f"you", staff),
        ("qq@friend.example", lambda r: f"好友{qq[(qq.index(r) + 1) % 3].split('@')[0]}给您发送了文件", qq),
        ("ap@vendor-h.example", "wxyqzw shared an invoice with you", [f"cust{i}@h-cust{i}.example" for i in range(3)]),
        ("x@y.example", "Hello", ["wxyqzw@h-vendor.example"]),
    ])
    root = one_case(tmp_path, rows)
    js, md = report(root)
    subjects = {r["subject"] for r in js["summary"]["inventories"]["subjects"]["top"]}
    assert "Dear <rcpt-name> <rcpt-name>, your e0-corp.example password expires" in subjects
    assert {c["template"] for c in camps(js)} >= {"<rcpt-mailbox> has shared a file with you",
                                                   "好友<rcpt-mailbox>给您发送了文件",
                                                   "<rcpt-mailbox> shared an invoice with you"}
    assert run_model(root, fake_model, monkeypatch) == 0
    names = ["tinaqz", "turnerqz", "omarqz", "pikeqz", "jd", "mark", "info", "zoeqzw", "384756291", "57713",
             "88812345", "wxyqzw"]
    text = shareable(root)
    assert leaked(text, ["tinaqz", "turnerqz", "omarqz", "pikeqz", "zoeqzw", "384756291", "57713", "88812345",
                         "wxyqzw"]) == []
    for lure in ("jd has", "mark has", "info has"):
        assert lure not in text and lure not in sent()
    assert leaked(sent(), names) == []


def test_a_masked_word_is_masked_in_every_row_so_rows_cannot_be_compared(tmp_path):
    # Finding 6: 'Will you join the call on Friday?' was masked only in will@'s row, so §6 showed both forms.
    rows = msg_rows([("cal@meet.example", "Will you join the call on Friday?",
                      ["will@corp-w.example"] + [f"u{i}@corp-w{i}.example" for i in range(6)])])
    rows.append(ev(T0 + 999, 999, "click", "will@corp-w.example", "x", "cal@meet.example",
                   url="https://will.track.example/a"))
    rows.append(ev(T0 + 1000, 1000, "click", "u1@corp-w1.example", "x", "cal@meet.example",
                   url="https://will.track.example/a"))
    root = one_case(tmp_path, rows)
    js, _ = report(root)
    subj = {r["subject"]: r["records"] for r in js["summary"]["inventories"]["subjects"]["top"]}
    assert subj["<rcpt-mailbox> you join the call on Friday?"] == 14 and not any(s.startswith("Will") for s in subj)
    hosts = {r["url_domain"]: r["clicks"] for r in js["summary"]["inventories"]["link_domains"]["top"]}
    assert hosts == {"<rcpt-mailbox>.track.example": 2}
    tpl = [c for c in camps(js) if c["sender"] == "cal@meet.example" and c["units"] == 7]
    assert tpl and tpl[0]["template"] == "<rcpt-mailbox> you join the call on friday?"
    assert tpl[0]["personalised_units"] == 0     # one recipient's word, not a personalised subject


def test_invisible_and_compatibility_characters_neither_split_campaigns_nor_hide_names(tmp_path):
    # Findings 7 and 9: zero-width, soft hyphen, word joiner, BOM, combining grapheme joiner and full-width
    # spellings split one lure into one campaign per message and kept the name readable.
    rc = [f"anna{i}.k@corp{i}.example" for i in range(9)]
    marks = ["​", "­", "⁠", "‌", "‍", "﻿", "͏"]

    def subject(r):
        i = rc.index(r)
        lp = r.split("@")[0]
        if i < len(marks):
            lp = lp[:2] + marks[i] + lp[2:]
        else:
            lp = "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in lp)   # full width
        return f"Hello {lp}, your mail{marks[i % len(marks)]}box is full"
    root = one_case(tmp_path, msg_rows([("it@quota-x.example", subject, rc)]))
    js, _ = report(root)
    assert [(c["template"], c["units"]) for c in camps(js)] == [("hello <rcpt-mailbox>, your mailbox is full", 9)]
    assert camps(js)[0]["example_subject"] == "Hello <rcpt-mailbox>, your mailbox is full"
    c = read(results(root) / "campaigns.csv")[0]
    import hashlib
    assert hashlib.sha256(f"{c['sender_key']}\n{c['template']}".encode()).hexdigest() == c["template_key"]
    assert leaked(shareable(root), [r.split("@")[0] for r in rc]) == []


def test_filters_and_file_names_holding_an_address_are_redacted(tmp_path):
    # Finding 8: the export filter and evidence file name were copied into the report.
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    src = write_csv(root / "evidence" / "activity-kimqzw.lee@victim-k.example.csv",
                    msg_rows([("x@y.example", "Hi", ["kimqzw.lee@victim-k.example", "u1@other.example"])]))
    assert main(["intake", str(root), str(src), "--source", "sendgrid-activity-csv", "--filter",
                 'to_email="kimqzw.lee@victim-k.example" AND last_event_time BETWEEN 2026-10-01 AND 2026-10-08']) in OK
    js, md = report(root)
    assert "kimqzw" not in shareable(root)
    assert 'to_email="<email>"' in md and js["evidence"][0]["filter"].startswith('to_email="<email>"')


def test_the_report_is_refused_and_deleted_when_an_address_reaches_an_output(tmp_path, monkeypatch, capsys):
    # The gate is the backstop: a recipient address in any output refuses the report (exit 3) and deletes it.
    root = one_case(tmp_path, msg_rows([("x@y.example", "Hi", ["leakqz@victim.example", "u1@other.example"])]))
    from valkyrie_ir.sendgrid import report as rep
    real = rep.render_markdown
    monkeypatch.setattr(rep, "render_markdown", lambda *a: real(*a) + "\nleakqz (at) victim.example\n")
    assert main(["sendgrid", "report", str(root)]) == 3
    err = capsys.readouterr().err
    assert "privacy gate" in err and "line" in err and "leakqz" not in err
    assert not list((root / "reports").glob("sendgrid-triage-*")) and not list(results_or_none(root))
    log = (root / "logs" / "valkyrie-audit.jsonl").read_text(encoding="utf-8")
    assert "sendgrid report" not in log


def results_or_none(root):
    return (root / "analysis" / "valkyrie" / "results").glob("sendgrid-*/*")


def test_enrich_run_refuses_rows_that_hold_a_recipient_address(tmp_path, fake_model, monkeypatch, capsys):
    # A sender that became a recipient address after the export (new evidence): nothing is sent.
    root = one_case(tmp_path, msg_rows([("boss.qz@corp.example", "Wire request", ["u1@a.example", "u2@b.example"])]))
    exp = export(root)
    src = write_csv(root / "evidence" / "b.csv", msg_rows([("x@y.example", "Hi", ["boss.qz@corp.example"])],
                                                          start=100))
    assert main(["intake", str(root), str(src), "--source", "sendgrid-activity-csv", "--filter", "t"]) in OK
    assert run_model(root, fake_model, monkeypatch, exp=exp) == 3
    assert "privacy gate: subjects.csv line 2" in capsys.readouterr().err
    assert FakeModel.seen == [] and not list(exp.glob("llm-*"))


# ----- grouping findings ---------------------------------------------------------------------------------------------

def test_random_codes_and_rotated_throwaway_domains_are_one_campaign(tmp_path):
    # Findings 11 and 12.
    rnd = random.Random(4)
    code = lambda k: "".join(rnd.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(k))   # noqa: E731
    rows = msg_rows([("sign@docs-x.example", lambda r: f"Document {code(6)} is ready for signature",
                      [f"s{i}@t{i}.example" for i in range(30)]),
                     ("billing@inv-x.example", lambda r: f"Invoice INV-{rnd.randint(1000, 9999)}-{code(3)} overdue",
                      [f"b{i}@t{i}.example" for i in range(30)])])
    # R1: 20 random addresses at 20 random domains, 5 recipients each; R2: one local part, domain changed every 4.
    r1 = []
    for k in range(20):
        frm = f"{code(6).lower()}@{code(8).lower()}-mail.example"
        r1 += msg_rows([(frm, "Your parcel could not be delivered", [f"p{k}{j}@d{j}.example" for j in range(5)])],
                       start=1000 + k * 10)
    doms = [f"{code(5).lower()}{n}-track.example" for n in range(15)]   # a new domain every four messages
    r2 = msg_rows([(lambda r: f"service@{doms[int(r[1:3]) // 4]}", "Track your shipment",
                    [f"q{i:02d}@e{i}.example" for i in range(60)])], start=2000)
    js, _ = report(one_case(tmp_path, rows + r1 + r2))
    by = {}
    for c in camps(js):
        by.setdefault(c["template"], []).append(c)
    assert [c["units"] for c in by["document # is ready for signature"]] == [30]
    assert [c["units"] for c in by["invoice inv-# overdue"]] == [30]
    parcel = by["your parcel could not be delivered"]
    assert len(parcel) == 1 and parcel[0]["sender"] == "<various From addresses>@<several domains>"
    track = by["track your shipment"]
    assert len(track) == 1 and track[0]["units"] == 60


def test_distinct_lures_sharing_a_frame_and_a_main_sender_stay_apart(tmp_path):
    # Over-merging checks: frequent templates keep their own campaign; a sender with most messages is not rotation.
    rows = msg_rows([("a@shop.example", f"Your {w} is ready", [f"{w}{i}@c{i}.example" for i in range(5)])
                     for w in ("invoice", "parcel", "password", "voucher", "statement")]
                    + [("news@shop.example", "Weekly offers", [f"n{i}@x{i}.example" for i in range(10)]),
                       ("deals@shop2.example", "Weekly offers", ["m1@y.example"]),
                       ("promo@shop3.example", "Weekly offers", ["m2@y.example"])])
    js, _ = report(one_case(tmp_path, rows))
    t = {c["template"] for c in camps(js)}
    assert {"your invoice is ready", "your parcel is ready", "your password is ready"} <= t
    offers = sorted(c["sender"] for c in camps(js) if c["template"] == "weekly offers")
    assert offers == ["deals@shop2.example", "news@shop.example", "promo@shop3.example"]


def test_hyphenated_organisations_kanji_names_and_sender_keys(tmp_path):
    # Findings 16, 17 and 19.
    orgs = ["acme-corp", "globex-inc", "initech", "umbrella", "stark-ind"]
    rcpts = [f"e{i}@{o}.example" for i, o in enumerate(orgs) for _ in range(1)] + \
            [f"f{i}@{o}.example" for i, o in enumerate(orgs)] + [f"g{i}@{o}.example" for i, o in enumerate(orgs)]
    label = lambda r: r.split("@")[1].split(".")[0]   # noqa: E731
    surnames = ["田中", "鈴木", "佐藤", "高橋", "伊藤", "渡辺"]
    jp = [f"{n}{k}@corp-jp.example" for n in ("tanaka", "suzuki", "sato", "takahashi", "ito", "watanabe")
          for k in range(3)]
    rows = msg_rows([
        ("hr@benefits-portal.example", lambda r: " ".join(x.capitalize() for x in label(r).split("-"))
         + " benefits enrollment closes Friday", rcpts),
        ("ceo@exec-mail.example", lambda r: "".join(x.capitalize() for x in label(r).split("-")) + " board memo",
         rcpts),
        ("info@jp-bank.example", lambda r: f"{surnames[jp.index(r) // 3]}様 お取引の確認をお願いします", jp),
        (lambda r: f"notify{int(r[1])}@x.example", "Parcel waiting", [f"n{i}@w{i}.example" for i in range(5)]),
        (lambda r: ["billing2", "support7", "noreply9"][int(r[1])] + "@x.example", "Invoice ready",
         [f"v{i}@w{i}.example" for i in range(3)]),
    ])
    js, _ = report(one_case(tmp_path, rows))
    t = {c["template"]: c for c in camps(js)}
    assert t["<rcpt-org> benefits enrollment closes friday"]["units"] == 15
    assert t["<rcpt-org> board memo"]["units"] == 15
    assert t["<rcpt-name>様 お取引の確認をお願いします"]["units"] == 18
    assert t["parcel waiting"]["sender"] == "notify#@x.example"
    assert t["invoice ready"]["sender"] == "<various From addresses>@x.example"
    assert len([c for c in camps(js) if c["template"] in t]) == len(t) == 5


# ----- n/a, restricted export and enrichment findings -------------------------------------------------------------

def test_restricted_export_and_trends_without_or_with_partial_event_columns(tmp_path):
    # Finding 13.
    hb = [h for h in HEADER if h != "event"]
    keep = [HEADER.index(h) for h in hb]
    noev = [[r[i] for i in keep] for r in msg_rows([("x@y.example", "Hi", ["p0@a.example", "q0@b.example"] * 3)])
            if r[2] == "processed"]
    root = one_case(tmp_path, noev, header=hb)
    js, md = report(root)
    assert "Repeat messages: 2 recipients were sent more than one message; the most to one recipient was 3" in md
    assert "The earliest sends cannot be listed: no export has an event column" in md
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    out = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    rr = {r["email"]: r for r in read(out / "repeat_recipients.csv")}
    assert rr["p0@a.example"]["messages"] == "3" and rr["p0@a.example"]["sends"] == ""
    assert rr["p0@a.example"]["records_without_event"] == "3"
    readme = (out / "README.txt").read_text(encoding="utf-8")
    assert "clicked.csv: recipients with at least one click event, with the clicked link domains. NOT EVALUABLE" in \
        readme and "earliest_recipients.csv" in readme
    # Export A with events, export B without: repeat sends count both.
    a = msg_rows([("x@y.example", "Hi", ["p0@a.example", "q0@b.example"])])
    b = [[r[i] for i in keep] for r in msg_rows([("x@y.example", "Hi", ["p0@a.example"] * 3 + ["q0@b.example"] * 4)],
                                                start=100) if r[2] == "processed"]
    root2 = new_case(tmp_path, [("a.csv", a, HEADER), ("b.csv", b, hb)], name="part")
    js2, md2 = report(root2)
    assert "Repeat messages: 2 recipients were sent more than one message; the most to one recipient was 5" in md2
    assert "has no event column, so its records are not among them" in md2


def test_campaign_counts_that_need_the_email_column_or_countable_messages_are_na(tmp_path):
    # Finding 18.
    hb = [h for h in HEADER if h != "email"]
    keep = [HEADER.index(h) for h in hb]
    root = one_case(tmp_path, [[r[i] for i in keep] for r in msg_rows([("x@y.example", "Hi", ["a@b.example"] * 5)])],
                    header=hb)
    js, _ = report(root)
    c = camps(js)[0]
    for k in ("recipients", "recipient_domains", "recipients_failed", "openers", "clickers", "personalised_units",
              "sender_in_rcpt_domain_units"):
        assert c[k] is None, k
    assert c["delivered"] == 5
    head = [h for h in HEADER if h not in ("message_id", "recv_message_id")]
    keep = [HEADER.index(h) for h in head]
    rows = [[r[i] for i in keep] for r in msg_rows([(lambda r: f"s{r[1]}@d{r[1]}.example", "Parcel",
                                                     [f"u{i}@c.example" for i in range(6)])]) if r[2] == "delivered"]
    js2, _ = report(one_case(tmp_path, rows, name="deliv", header=head))
    c = camps(js2)[0]
    assert c["units"] is None and c["personalised_units"] is None
    assert "of the 6 records with this subject" in c["sender_note"]


def test_enrich_export_ranks_by_messages_and_answers_left_by_regrouping_are_counted(tmp_path, capsys):
    # Findings 14 and 15.
    hb = [h for h in HEADER if h not in ("event", "mx")]
    keep = [HEADER.index(h) for h in hb]
    a = msg_rows([("t@test.example", "Small test", ["s1@a.example", "s2@a.example"])])
    b = [[r[i] for i in keep] for r in msg_rows([("lure@bad.example", "Huge lure",
                                                  [f"v{i}@d{i % 9}.example" for i in range(50)])], start=100)
         if r[2] == "processed"]
    root = new_case(tmp_path, [("a.csv", a, HEADER), ("b.csv", b, hb)])
    exp = export(root, "--subjects", "1")
    subj = read(exp / "subjects.csv")
    assert [r["template"] for r in subj] == ["huge lure"] and subj[0]["messages"] == "50"
    assert subj[0]["processed"] == "" and subj[0]["records_without_event"] == "50"
    assert "(1 of 2 campaigns, 96.2% of messages)" in (exp / "README.md").read_text(encoding="utf-8")
    # Answers for 'Your Acme account will be closed', then more evidence turns it into '<rcpt-org> account ...'.
    root2 = one_case(tmp_path, msg_rows([("it@x.example", "Your Acme account will be closed",
                                          ["u1@acme-corp.example"]),
                                         ("q@x.example", "Quarterly report", ["u2@acme-corp.example"])]), name="re")
    exp2 = export(root2)
    src = write_csv(root2 / "evidence" / "b.csv", msg_rows(
        [("it@x.example", lambda r: f"Your {r.split('@')[1].split('-')[0].capitalize()} account will be closed",
          ["u3@globex-corp.example", "u4@initech-corp.example"])], start=100))
    assert main(["intake", str(root2), str(src), "--source", "sendgrid-activity-csv", "--filter", "t"]) in OK
    filled = exp2 / "filled" / "subjects-01.csv"
    with open(filled, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["key", "language", "translation_en", "intent", "impersonated_brand", "theme", "confidence",
                    "notes"])
        w.writerows([[r["key"], "English", "t", "credential phishing", "", "x", "low", ""]
                     for r in read(exp2 / "subjects.csv")])
    capsys.readouterr()
    assert main(["sendgrid", "enrich-import", str(root2), str(exp2), "--enriched-by", "test"]) == 1
    assert "the evidence changed after this export" in capsys.readouterr().err
    js, md = report(root2)
    cv = js["targeting"]["enrichment"]["coverage"]
    assert cv["subjects_answers_unmatched"] == 1 and cv["campaigns_enriched"] == 1
    assert "1 imported subject answer(s) match no campaign of this analysis" in md


def test_short_colleague_names_and_templates_differing_only_by_a_mask(tmp_path):
    # A 2-letter mailbox name is masked in text sent to a colleague; one that is a common word ('is') only in text
    # sent to at most three organisation domains. Templates that differ only where one masks a word are one
    # campaign, and its template keeps the mask.
    inv = ["pat@a-co.example"] + [f"u{i}@b{i}-co.example" for i in range(6)]
    rows = msg_rows([
        ("ap@inv.example", lambda r: f"invoice {1000 + inv.index(r)} from jo", inv),
        ("ap@inv2.example", lambda r: f"invoice {2000 + inv.index(r)} from jo", inv[5:]),
        ("dl@parcel.example", "Your parcel is waiting", ["kim@c-co.example"]),
        ("dl@parcel.example", "Your order is ready", ["kim@c-co.example"] + inv[1:5]),
        ("x@y.example", "Hello", ["jo@a-co.example", "is@c-co.example"]),
    ])
    root = one_case(tmp_path, rows)
    js, _ = report(root)
    subjects = {r["subject"] for r in js["summary"]["inventories"]["subjects"]["top"]}
    assert "invoice 1000 from <rcpt-mailbox>" in subjects      # to pat@a-co.example, a colleague of jo@
    assert "invoice 1001 from jo" in subjects                  # to u0@b0-co.example, no colleague of jo@
    assert {"Your parcel <rcpt-mailbox> waiting", "Your order is ready"} <= subjects
    ap = [c for c in camps(js) if c["sender"] == "ap@inv.example"]
    assert [(c["template"], c["units"]) for c in ap] == [("invoice # from <rcpt-mailbox>", 7)]
    # ...and for a sender that used only the unmasked form, so senders rotated per message share one template
    ap2 = [c for c in camps(js) if c["sender"] == "ap@inv2.example"]
    assert [(c["template"], c["units"]) for c in ap2] == [("invoice # from <rcpt-mailbox>", 2)]
    assert not any(c["template"].endswith(" jo") for c in camps(js))
