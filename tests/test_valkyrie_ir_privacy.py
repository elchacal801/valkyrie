"""Tests for recipient privacy (normalization, the recipient name set, masking by lookup, the privacy gate) and for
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


def report(root, *args) -> tuple[dict, str]:
    assert main(["sendgrid", "report", str(root), *args]) in OK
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
    return privacy.normalize("\n".join(parts))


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
                   {"key": r["key"], "organization": "O", "description": "d", "sector": "other", "hq_country": "",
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
    """The question rows the fake model was sent (the fixed instructions left out), normalized."""
    rows = []
    for body in FakeModel.seen:
        user = body["messages"][-1]["content"]
        rows += json.loads(user.split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
    return privacy.normalize(json.dumps(rows, ensure_ascii=False))


# ----- the privacy module on its own ------------------------------------------------------------------------------

def names_of(*addrs, consumer=()):
    recs = []
    for a in addrs:
        k = privacy.address(a)
        d = k.rpartition("@")[2]
        recs.append((k, d, d, d in consumer))
    return privacy.Names(recs)


def test_normalization_folds_width_case_and_invisible_characters():
    assert privacy.normalize("ＡＮＮＡ\u200b.K\u00ad") == "anna.k"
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
    assert m("Hello an\u200bna.k, your mail\u00adbox is full") == "Hello <rcpt-mailbox>, your mailbox is full"
    assert m("Hi a\u034fnna.k") == "Hi <rcpt-mailbox>"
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
        assert "b.csv (data row 2, column 'h')" in str(e.value) and "kimqzw" not in str(e.value), leak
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
    # numeric mailbox name; a vendor's mailbox name in a lure to other organizations.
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
    # A link host clicked by will@ and by another recipient is an indicator domain, not personalized for will@: it
    # stays readable, and the gate does not mask it either.
    hosts = {r["url_domain"]: r["clicks"] for r in js["summary"]["inventories"]["link_domains"]["top"]}
    assert hosts == {"will.track.example": 2}
    tpl = [c for c in camps(js) if c["sender"] == "cal@meet.example" and c["units"] == 7]
    assert tpl and tpl[0]["template"] == "<rcpt-mailbox> you join the call on friday?"
    assert tpl[0]["personalized_units"] == 0     # one recipient's word, not a personalized subject


def test_invisible_and_compatibility_characters_neither_split_campaigns_nor_hide_names(tmp_path):
    # Findings 7 and 9: zero-width, soft hyphen, word joiner, BOM, combining grapheme joiner and full-width
    # spellings split one lure into one campaign per message and kept the name readable.
    rc = [f"anna{i}.k@corp{i}.example" for i in range(9)]
    marks = ["\u200b", "\u00ad", "\u2060", "\u200c", "\u200d", "\ufeff", "\u034f"]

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
    named = write_csv(root / "evidence" / "activity-kimqzw.lee@victim-k.example.csv",
                      msg_rows([("x@y.example", "Hi", ["kimqzw.lee@victim-k.example", "u1@other.example"])]))
    flt = 'to_email="kimqzw.lee@victim-k.example" AND last_event_time BETWEEN 2026-10-01 AND 2026-10-08'
    # a path that holds an address is refused: case.json and the audit log record evidence paths as they are
    assert main(["intake", str(root), str(named), "--source", "sendgrid-activity-csv", "--filter", flt]) == 3
    src = named.rename(root / "evidence" / "activity.csv")
    assert main(["intake", str(root), str(src), "--source", "sendgrid-activity-csv", "--filter", flt]) in OK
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


def test_hyphenated_organizations_kanji_names_and_sender_keys(tmp_path):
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
    js, _ = report(root, "--no-recipient-column")
    c = camps(js)[0]
    for k in ("recipients", "recipient_domains", "recipients_failed", "openers", "clickers", "personalized_units",
              "sender_in_rcpt_domain_units"):
        assert c[k] is None, k
    assert c["delivered"] == 5
    head = [h for h in HEADER if h not in ("message_id", "recv_message_id")]
    keep = [HEADER.index(h) for h in head]
    rows = [[r[i] for i in keep] for r in msg_rows([(lambda r: f"s{r[1]}@d{r[1]}.example", "Parcel",
                                                     [f"u{i}@c.example" for i in range(6)])]) if r[2] == "delivered"]
    js2, _ = report(one_case(tmp_path, rows, name="deliv", header=head))
    c = camps(js2)[0]
    assert c["units"] is None and c["personalized_units"] is None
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
    # A 2-letter mailbox name is masked in subjects sent to a colleague; one that is a common word ('is') only in
    # subjects sent to at most three organization domains. The masks are decided per subject with its numbers read as
    # one, so 'invoice 1001 from jo' to a customer is masked like 'invoice 1000 from jo' to jo's colleague and the
    # rows cannot be compared; a subject that differs in a word is decided on its own.
    inv = ["pat@a-co.example"] + [f"u{i}@b{i}-co.example" for i in range(6)]
    rows = msg_rows([
        ("ap@inv.example", lambda r: f"invoice {1000 + inv.index(r)} from jo", inv),
        ("ap@inv2.example", lambda r: f"invoice {2000 + inv.index(r)} from jo", inv[5:]),
        ("ap@inv3.example", "reminder from jo", inv[1:3]),
        ("dl@parcel.example", "Your parcel is waiting", ["kim@c-co.example"]),
        ("dl@parcel.example", "Your order is ready", ["kim@c-co.example"] + inv[1:5]),
        ("x@y.example", "Hello", ["jo@a-co.example", "is@c-co.example"]),
    ])
    root = one_case(tmp_path, rows)
    js, _ = report(root)
    subjects = {r["subject"] for r in js["summary"]["inventories"]["subjects"]["top"]}
    assert "invoice 1000 from <rcpt-mailbox>" in subjects      # to pat@a-co.example, a colleague of jo@
    assert "invoice 1001 from <rcpt-mailbox>" in subjects      # to u0@b0-co.example: the same subject, numbers aside
    assert not any(s.startswith("invoice") and s.endswith(" jo") for s in subjects)
    assert "reminder from jo" in subjects                      # sent only to other organizations (a documented limit)
    assert {"Your parcel <rcpt-mailbox> waiting", "Your order is ready"} <= subjects
    ap = [c for c in camps(js) if c["sender"] == "ap@inv.example"]
    assert [(c["template"], c["units"]) for c in ap] == [("invoice # from <rcpt-mailbox>", 7)]
    ap2 = [c for c in camps(js) if c["sender"] == "ap@inv2.example"]
    assert [(c["template"], c["units"]) for c in ap2] == [("invoice # from <rcpt-mailbox>", 2)]


# ----- fifth review: privacy ---------------------------------------------------------------------------------------

def test_addresses_and_domains_are_read_with_their_accents_and_names_in_every_spelling():
    # Problems 2, 3, 7, 8, 10 and 13 on the privacy module alone.
    n = names_of("jd@xn--bcher-kva.example", "tinaqm.turnerqm@xn--mller-e-n2a.example", "info@xn--mller-e-n2a.example",
                 "tinaqz.turnerqz@f-corp.example", "jsmithqz@g2-corp.example", "annqzx@h1-corp.example",
                 "bobqzx@h2-corp.example", "camqzx@h3-corp.example", "danqzx@h4-corp.example",
                 "eveqzx@h5-corp.example", "иванкз@corp-r.example", "hr@d-corp.example",
                 "zara.fziqxon@x-corp.example", "u1@fziqxon-group.example")
    gate = n.gate()
    # (2) an accented IDN domain is its xn-- form: the gate, the spaced form and the domain-named rule find it
    for leak in ("jd@bücher.example", "JD@BÜCHER.EXAMPLE", "jd @ bücher.example", "write to jd at bücher.example",
                 "info (at) müller-e (.) example", "info@müller-e[.]example"):
        assert set(gate.address_lines(privacy.normalize(leak))) == {1}, leak
        assert gate.mask_value(leak)[1], leak
    assert n.mask("Write to jd at bücher.example")[0] == "Write to <email>"
    assert n.mask("Turnerqm (müller-e.example) sent you a file")[0] == "<rcpt-name> (müller-e.example) sent you a file"
    # (3) the parts of a first.last mailbox name with any separator, in either order, or as an initial
    m = lambda s, **kw: n.mask(s, **kw)[0]   # noqa: E731
    for v, shown in (("tinaqz_turnerqz", "<rcpt-name>_<rcpt-name>"), ("Tinaqz-Turnerqz", "<rcpt-name>-<rcpt-name>"),
                     ("Turnerqz, Tinaqz", "<rcpt-name>, <rcpt-name>"), ("Turnerqz Tinaqz", "<rcpt-name> <rcpt-name>"),
                     ("T. Turnerqz", "<rcpt-name>. <rcpt-name>"), ("Tinaqz/Turnerqz", "<rcpt-name>/<rcpt-name>"),
                     ("turnerqztinaqz", "<rcpt-name>")):
        assert m(f"{v} shared a document with you") == f"{shown} shared a document with you", v
    assert m("Tinaqz shared a document with you") == "Tinaqz shared a document with you"   # one piece alone
    # A pair is masked whole or not at all; an initial only before '. ' or a space. A CSV time next to a recipient
    # domain whose label equals a last name is left alone.
    assert m("Z, Fziqxon sent") == "Z, Fziqxon sent" and m("Z. Fziqxon sent") == "<rcpt-name>. <rcpt-name> sent"
    assert gate.mask_value("2025-10-07T00:01:48Z,fziqxon-group.example,org") == \
        ("2025-10-07T00:01:48Z,fziqxon-group.example,org", False)
    # (7) look-alike letters, small capitals, letters written apart, enclosing marks and the blank Braille pattern
    for v in ("аnnqzx", "ʙᴏʙǫᴢx", "c a m q z x", "d⃝anqzx", "eve\u2800qzx"):
        assert m(f"Hello {v}, your mailbox is full") == "Hello <rcpt-mailbox>, your mailbox is full", v
    # (8) '(.)' for '.' in an address written out
    assert m("Contact hr(at)d-corp(.)example for your refund") == "Contact <email> for your refund"
    # (10) a colleague's name in a word written in camel case, in text sent to their organization
    assert m("VoicemailFromJsmithqz.wav attached", orgs=["g2-corp.example"]) == \
        "VoicemailFrom<rcpt-mailbox>.wav attached"
    # (13) a punycode label is looked up in its Unicode form; the public suffix is never masked. In a domain only
    # full names, name pairs and the own recipients' names are masked: another recipient's single mailbox name
    # leaves an indicator domain readable.
    rid = {"иванкз@corp-r.example": 10, "jsmithqz@g2-corp.example": 4}
    assert n.mask_host("xn--80adqbmr.login-r.example", own=[rid["иванкз@corp-r.example"]]) == \
        ("<rcpt-mailbox>.login-r.example",) * 2
    assert n.mask_host("xn--80adqbmr.login-r.example") == ("xn--80adqbmr.login-r.example",) * 2
    assert n.mask_host("tinaqz-turnerqz.files-k2.example")[0] == "<rcpt-name>-<rcpt-name>.files-k2.example"
    assert n.mask_host("tinaqzturnerqz.files-k2.example")[0] == "<rcpt-name>.files-k2.example"
    assert n.mask_host("jsmithqz.example", own=[rid["jsmithqz@g2-corp.example"]])[0] == "<rcpt-mailbox>.example"
    assert n.mask_host("jsmithqz.example")[0] == "jsmithqz.example"
    assert n.mask_host("plain.example") == ("plain.example", "plain.example")
    # (1) a registrable sender domain is exempt from the gate, its subdomain labels are not
    n.add_exempt(["secure-login.example"])
    assert n.gate().mask_value("alerts@jsmithqz.secure-login.example") == \
        ("alerts@<rcpt-mailbox>.secure-login.example", False)


def test_from_domains_holding_recipient_names_are_masked_everywhere(tmp_path, fake_model, monkeypatch):
    # Problem 1: per-recipient From subdomains (one message each, and three messages) and a registrable From domain
    # that spells a mailbox name were shown in senders.csv, the report, campaigns.csv, the export and model rows.
    lp = lambda r: r.split("@")[0]   # noqa: E731
    rows = msg_rows([
        (lambda r: f"alerts@{lp(r).replace('.', '-')}.secure-login.example", "Your document is ready",
         ["jsmithqz@corp1.example", "mleeqz@corp2.example", "annqzv.k@corp3.example"]),
        ("it@pkqzw.quota-check.example", "Mailbox quota warning", ["pkqzw@corp4.example"] * 3),
        ("x@rbqzw-corp5-example.verify-now.example", "Verify now", ["rbqzw@corp5.example"]),
        ("hr@kimqzv.example", "Payroll update", ["kimqzv@corp6.example"]),
        ("news@plain-sender.example", "Newsletter", ["u1@corp7.example"]),
    ])
    root = one_case(tmp_path, rows)
    js, md = report(root)
    senders = {r["from_addr"] for r in read(results(root) / "senders.csv")}
    assert senders == {"alerts@<rcpt-mailbox>.secure-login.example",
                       "alerts@<rcpt-name>-<rcpt-name>.secure-login.example",
                       "it@<rcpt-mailbox>.quota-check.example", "x@<rcpt-mailbox>-corp5-example.verify-now.example",
                       "hr@<rcpt-mailbox>.example", "news@plain-sender.example"}
    by = {c["template"]: c for c in camps(js)}
    assert (by["your document is ready"]["sender"], by["your document is ready"]["units"]) == \
        ("alerts@secure-login.example", 3)
    assert (by["mailbox quota warning"]["sender"], by["mailbox quota warning"]["units"]) == \
        ("it@<rcpt-mailbox>.quota-check.example", 3)
    assert by["payroll update"]["sender"] == "hr@<rcpt-mailbox>.example"
    assert by["payroll update"]["sender_key"] == "hr@<rcpt-mailbox>.example"
    exported = {r["sender"] for r in read(export(root) / "subjects.csv")}
    assert "hr@<rcpt-mailbox>.example" in exported and "it@<rcpt-mailbox>.quota-check.example" in exported
    assert run_model(root, fake_model, monkeypatch) == 0
    names = ["jsmithqz", "mleeqz", "annqzv", "annqzv-k", "pkqzw", "rbqzw", "kimqzv"]
    assert leaked(shareable(root), names) == [] and leaked(sent(), names) == []


def test_name_spellings_in_subjects_senders_and_link_hosts_are_masked(tmp_path, fake_model, monkeypatch):
    # Problems 2, 3, 7, 8, 10 and 13 end to end: other separators, reversed order and initials in subjects, display
    # names, From local parts and link hosts; accented IDN domains named in subjects; look-alike spellings; a
    # colleague's name in camel case; '(.)' in an obfuscated address; a punycode link host.
    staff = ["tinaqz.turnerqz@f-corp.example", "c1qz@f-corp.example", "c2qz@f-corp.example",
             "jsmithqz@f-corp.example"]
    cust = [f"cust{i}qz@cust{i}-f.example" for i in range(3)]
    click = lambda r, url: [ev(T0 + 5000 + cust.index(r), 5000 + cust.index(r), "click", r, "Open",  # noqa: E731
                               "s@f2.example", url=url)]
    groups = [("news@nl-f.example", "Weekly newsletter", staff[:1] + staff[3:])]
    for v in ("tinaqz_turnerqz", "Tinaqz-Turnerqz", "Turnerqz, Tinaqz", "T. Turnerqz", "Tinaqz/Turnerqz"):
        groups += [("share@docs-f.example", f"{v} shared a document with you", staff[1:3]),
                   (f"{v} <ceo@exec-f.example>", "Approval", staff[1:3])]
    groups += [("tinaqz_turnerqz@spoof-k.example", "Request", staff[1:3]),
               ("turnerqz.tinaqz@spoof-k2.example", "Request 2", staff[1:3]),
               ("vm@vm-f.example", "VoicemailFromJsmithqz.wav attached", staff[1:3]),
               ("JsmithqzDocs@share-f.example", "Message", staff[1:3]),
               ("billing@inv-f.example", "Turnerqz, Tinaqz sent you an invoice", cust),
               ("refund@r-f.example", "Contact hr(at)f-corp(.)example for your refund", cust),
               ("it@q-h.example", lambda r: "Hello {}, your mailbox is full".format(
                   {"annqzx@h1-corp.example": "аnnqzx", "bobqzx@h2-corp.example": "ʙᴏʙǫᴢx",
                    "camqzx@h3-corp.example": "c a m q z x", "danqzx@h4-corp.example": "d⃝anqzx",
                    "eveqzx@h5-corp.example": "eve\u2800qzx"}[r]),
                ["annqzx@h1-corp.example", "bobqzx@h2-corp.example", "camqzx@h3-corp.example",
                 "danqzx@h4-corp.example", "eveqzx@h5-corp.example"]),
               ("x@y.example", "Hi", ["jd@xn--mller-e-n2a.example", "tinaqm.turnerqm@xn--mller-e-n2a.example",
                                      "иванкз@corp-r.example", "hr@f-corp.example"]),
               ("x@other-m.example", "Write to jd at müller-e.example", cust),
               ("x@other-m.example", "Turnerqm (müller-e.example) sent you a file", cust)]
    rows = msg_rows(groups)
    for r, url in zip(cust, ("https://tinaqz-turnerqz.files-k2.example/doc", "https://xn--80adqbmr.login-r.example/x",
                             "https://turnerqz.tinaqz.files-k3.example/doc")):
        rows += click(r, url)
    root = one_case(tmp_path, rows)
    js, md = report(root)
    # The punycode host spells another recipient's mailbox name (not the clicking recipient's): an indicator domain
    # that stays readable.
    hosts = {r["url_domain"] for r in read(results(root) / "link_domains.csv")}
    assert hosts == {"<rcpt-name>-<rcpt-name>.files-k2.example", "xn--80adqbmr.login-r.example",
                     "<rcpt-name>.<rcpt-name>.files-k3.example"}
    hello = [c for c in camps(js) if c["template"].startswith("hello")]
    assert [(c["template"], c["units"]) for c in hello] == [("hello <rcpt-mailbox>, your mailbox is full", 5)]
    subjects = {r["subject"] for r in js["summary"]["inventories"]["subjects"]["top"]}
    assert {"Write to <email>", "<rcpt-name> (müller-e.example) sent you a file",
            "Contact <email> for your refund"} <= subjects
    assert run_model(root, fake_model, monkeypatch) == 0
    names = ["tinaqz", "turnerqz", "jsmithqz", "annqzx", "аnnqzx", "ʙᴏʙǫᴢx", "c a m q z x", "d⃝anqzx", "eve\u2800qzx",
             "jd", "turnerqm", "tinaqm", "hr(at)"]
    assert leaked(shareable(root), names) == [] and leaked(sent(), names) == []


class EchoModel(FakeModel):
    """A fake model on 127.0.0.1 whose domain answers name a guessed role address at the domain (a recipient
    address of the case) and another address; it never stops doing so when asked again."""

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        FakeModel.seen.append(body)
        rows = json.loads(body["messages"][1]["content"].split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
        answers = []
        for r in rows:
            if "template" in r:
                answers.append({"key": r["key"], "language": "English", "translation_en": "t", "theme": "x",
                                "intent": "credential phishing", "impersonated_brand": "", "confidence": "low",
                                "notes": "replies go to billing@vendor-q.example"})
            else:
                dom = privacy.idna_unicode(r["key"])
                answers.append({"key": r["key"], "organization": "Acme", "sector": "other", "hq_country": "",
                                "description": f"Small firm; general inquiries go to info@{dom}",
                                "confidence": "low", "notes": ""})
        data = json.dumps({"choices": [{"message": {"content": json.dumps({"answers": answers},
                                                                          ensure_ascii=False)}}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def test_model_answers_holding_a_recipient_address_are_refused_and_never_kept(tmp_path, monkeypatch, capsys):
    # Problems 2 and 4: a model guessed info@<domain>, a recipient address (ASCII and accented IDN domains). It was
    # imported, kept in filled/ and the transcript, and blocked every later report (exit 3), or with an accented
    # domain passed the gate and was kept in the report.
    FakeModel.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), EchoModel)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        root = one_case(tmp_path, msg_rows([("b@x-e.example", "Invoice", ["info@acme-e.example", "bob@acme-e.example",
                                                                           "info@xn--mller-e-n2a.example"])]))
        exp = export(root)
        assert run_model(root, f"http://127.0.0.1:{srv.server_address[1]}", monkeypatch, exp=exp) == 1
        err = capsys.readouterr().err
        assert "2 answer(s) were rejected" in err and "info@" not in err
    finally:
        srv.shutdown()
    # The retry names the problem, never the value; the transcript keeps the reply with addresses replaced.
    retry = [b["messages"][1]["content"] for b in FakeModel.seen if "rejected for these reasons" in
             b["messages"][1]["content"]]
    assert retry and all("description holds a recipient address" in r and "info@" not in r for r in retry)
    tr = next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8")
    assert "info@" not in tr and "billing@" not in tr and '"response_masked"' in tr
    filled = "".join(p.read_text(encoding="utf-8") for p in (exp / "filled").glob("*.csv"))
    assert "info@" not in filled and "replies go to <email>" in filled
    assert "info@" not in shareable(root) and "billing@" not in shareable(root)
    js, md = report(root)
    camp = js["targeting"]["enrichment"]["campaigns"]["top"]
    assert camp and camp[0]["notes"] == "replies go to <email>"


def test_analyst_answers_are_checked_on_import_and_stored_addresses_are_withheld(tmp_path, monkeypatch, capsys):
    # Problem 4: enrich-import refuses a value holding a recipient address (named by file, line and column), stores
    # other addresses as <email>; a value stored before answers were checked is withheld in the report, which names
    # the import and the key instead of refusing every report.
    root = one_case(tmp_path, msg_rows([("b@x-e.example", "Invoice", ["info@acme-e.example", "kimqzw@acme-e.example",
                                                                       "u1@other-e.example"])]))
    exp = export(root)
    cols = ["key", "organization", "description", "sector", "hq_country", "confidence", "notes"]

    def answer(name, desc):
        p = write_csv(exp / "filled" / name, [["acme-e.example", "Acme", desc, "other", "", "low", ""]], cols)
        return main(["sendgrid", "enrich-import", str(root), str(exp), "--files", p.name, "--enriched-by", "t"])
    for desc in ("write to INFO@acme-e.example", "write to info (at) acme-e [dot] example",
                 "write to info at acme-e.example"):
        assert answer("domains-1.csv", desc) == 3
        err = capsys.readouterr().err
        assert "domains-1.csv line 2: description holds a recipient address" in err and "info" not in \
            err.split("description holds")[0].split("line 2")[1], desc
    assert answer("domains-2.csv", "sales go to sales@vendor-q.example; ask Kimqzw") in OK
    imp = sorted((root / "analysis" / "valkyrie" / "enrichment").glob("import-*"))[-1]
    assert read(imp / "domains.csv")[0]["description"] == "sales go to <email>; ask <rcpt-mailbox>"
    # A value stored before answers were checked (the check bypassed here) is withheld, not a refused report.
    monkeypatch.setattr(privacy.Gate, "answer", lambda self, s: (s, False))
    assert answer("domains-3.csv", "write to info@acme-e.example") in OK
    monkeypatch.undo()
    capsys.readouterr()
    assert main(["sendgrid", "report", str(root)]) == 1
    err = capsys.readouterr().err
    assert "import 2, domains key 'acme-e.example', description" in err and "info@" not in err
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text(encoding="utf-8"))
    dom = js["targeting"]["enrichment"]["domains"]["top"][0]
    assert dom["description"] == "<withheld: holds a recipient address>"
    assert "info@" not in shareable(root)


# ----- fifth review: grouping --------------------------------------------------------------------------------------

def test_brand_lures_stay_apart_and_a_code_equal_to_a_mailbox_name_joins_its_lure(tmp_path):
    # Problem 5: a recipient mailbox named after a brand joined four brand lures into one '<rcpt-mailbox>' campaign;
    # one random code equal to a mailbox name relabeled a whole campaign's template as <rcpt-mailbox>.
    rnd = random.Random(7)
    codes = ["".join(rnd.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(6)) for _ in range(40)]
    codes[17] = "NJTIGN"
    brands = ("Netflix", "Paypal", "Amazon", "Apple")
    rows = msg_rows([("orders@notify-m.example", "Order received", ["paypal@shop-m.example", "njtign@shop-n.example"])]
                    + [("alerts@acct-m.example", f"Your {b} account is suspended",
                        [f"{b.lower()}fan{i}@c{i}-m.example" for i in range(10)]) for b in brands]
                    + [("sign@docs-n.example",
                        lambda r: f"Document {codes[int(r.split('@')[0][1:])]} is ready for signature",
                        [f"s{i}@t{i}-n.example" for i in range(40)])])
    root = one_case(tmp_path, rows)
    js, _ = report(root)
    alerts = sorted((c["template"], c["units"]) for c in camps(js) if c["sender"] == "alerts@acct-m.example")
    assert alerts == [("your <rcpt-mailbox> account is suspended", 10), ("your amazon account is suspended", 10),
                      ("your apple account is suspended", 10), ("your netflix account is suspended", 10)]
    sign = [(c["template"], c["units"]) for c in camps(js) if c["sender"] == "sign@docs-n.example"]
    assert sign == [("document # is ready for signature", 40)]
    assert leaked(shareable(root), ["paypal", "njtign"]) == []


def test_a_short_name_masked_for_colleagues_joins_its_lure(tmp_path):
    # Problem 5: the join of a template that masks a word with one that shows it is kept for recipient names: 'jo'
    # is masked only in the subjects sent to jo's colleagues, which differ from the others in the greeting. Joined
    # templates take the form of the one used most (of two used as often, the masked one), so a mask is never
    # carried from a few subjects to a frequent template.
    lp = lambda r: r.split("@")[0]   # noqa: E731
    cust = ["annqzw@globex-g.example", "benqzw@initech-g.example", "camqzw@umbrella-g.example"]
    rows = msg_rows([("x@y.example", "Hello", ["jo@vendor-v.example", "al@vendor-w.example"]),
                     ("billing@inv-v.example", lambda r: f"Hello {lp(r)}, a statement from jo",
                      ["payqzw@vendor-v.example", "accqzw@vendor-v.example", "hrqzw@vendor-v.example"] + cust),
                     ("notice@inv-w.example", lambda r: f"Hello {lp(r)}, a reminder from al",
                      ["payqzw@vendor-w.example"] + cust)])
    root = one_case(tmp_path, rows)
    js, _ = report(root)
    st = [(c["template"], c["units"]) for c in camps(js) if c["sender"] == "billing@inv-v.example"]
    assert st == [("hello <rcpt-mailbox>, a statement from <rcpt-mailbox>", 6)]
    rm = [(c["template"], c["units"]) for c in camps(js) if c["sender"] == "notice@inv-w.example"]
    assert rm == [("hello <rcpt-mailbox>, a reminder from al", 4)]


def test_short_names_that_vary_and_a_single_colleague_mask_stay_in_their_lure(tmp_path):
    # Problem 5 at volume: 'XX shared a file with you' with many 1-2 character recipient names sent outside their
    # organizations stays one campaign with the masked subjects, and one subject whose 'is' was masked for a colleague
    # of is@ does not relabel the frequent template.
    rnd = random.Random(3)
    short = sorted({"".join(rnd.choice("bcdfghjklmnpqrstvwxz") for _ in range(rnd.choice((1, 2)))) for _ in range(40)})
    rows = msg_rows([("x@y.example", "Hello", [f"{n}@s{i}-org.example" for i, n in enumerate(short)]
                      + ["is@c-org.example", "jsmithqz@j-org.example", "mleeqz@m-org.example"])])
    cust = [f"u{i}@cust{i}-x.example" for i in range(60)]
    names = short + ["jsmithqz", "mleeqz"] * 20
    rows += msg_rows([("files@share-x.example", lambda r: f"{names[cust.index(r) % len(names)]} shared a file with you",
                       cust)], start=1000)
    lp = lambda r: r.split("@")[0]   # noqa: E731
    rows += msg_rows([("dl@parcel-x.example", lambda r: f"Hello {lp(r)}, your parcel is waiting",
                       [f"p{i}qz@cust{i}-x.example" for i in range(30)] + ["kimqz@c-org.example"])], start=2000)
    # ... nor do a few subjects with a random code whose 'is' was masked for colleagues of is@.
    code = lambda: "".join(rnd.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(6))   # noqa: E731
    rows += msg_rows([("sign@docs-x.example", lambda r: f"Document {code()} is ready for signature",
                       [f"d{i}@cust{i}-x.example" for i in range(40)] + [f"c{i}qz@c-org.example" for i in range(5)])],
                     start=3000)
    js, _ = report(one_case(tmp_path, rows))
    files = [(c["template"], c["units"]) for c in camps(js) if c["sender"] == "files@share-x.example"]
    assert files == [("<rcpt-mailbox> shared a file with you", 60)]
    parcel = [(c["template"], c["units"]) for c in camps(js) if c["sender"] == "dl@parcel-x.example"]
    assert parcel == [("hello <rcpt-mailbox>, your parcel is waiting", 31)]
    sign = [(c["template"], c["units"]) for c in camps(js) if c["sender"] == "sign@docs-x.example"]
    assert sign == [("document # is ready for signature", 45)]


def test_a_short_code_lure_at_volume_is_one_campaign(tmp_path):
    # Problem 6: 'Invoice INV-<4 digits>-<3 letters> overdue' at 30,000 messages split into thousands of campaigns,
    # because a 3-letter code repeats a few times at this volume.
    rnd = random.Random(5)
    n = 30_000
    subj = [f"Invoice INV-{rnd.randint(1000, 9999)}-{''.join(rnd.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ') for _ in range(3))}"
            f" overdue" for _ in range(n)]
    rcpt = [f"u{i}@org{i % 500}-c.example" for i in range(n)]
    rows = msg_rows([("billing@inv-q.example", lambda r: subj[int(r.split("@")[0][1:])], rcpt)])
    js, _ = report(one_case(tmp_path, rows))
    assert [(c["template"], c["units"]) for c in camps(js)] == [("invoice inv-# overdue", n)]


def test_a_lure_from_each_recipients_own_address_is_one_campaign(tmp_path):
    # Problem 12: the same local part at two organizations made part of a self-spoofed lure a separate campaign
    # ('<recipient address>@<rcpt-org-domain>', with a misleading note).
    rc = ["info@o1-s.example", "info@o2-s.example", "kdxqz@o3-s.example", "mzyqz@o4-s.example", "pqrqz@o5-s.example",
          "tuvqz@o6-s.example"]
    rows = msg_rows([(lambda r: r, "Mailbox storage alert", rc)])
    root = one_case(tmp_path, rows)
    js, _ = report(root)
    c = [(c["sender"], c["units"]) for c in camps(js)]
    assert c == [("<withheld: same address as the recipient>", 6)]
    row = read(results(root) / "campaigns.csv")[0]
    assert row["sender_note"].startswith("From was each recipient's own address")
    # ... and a lure From a colleague's address (itself a recipient) at each recipient's organization, also when two
    # organizations' senders share a local part ('info'), is one campaign.
    pairs = [("info@p1-s.example", "kimqz@p1-s.example"), ("info@p2-s.example", "leeqz@p2-s.example"),
             ("anaqz@p3-s.example", "bobqz@p3-s.example"), ("carqz@p4-s.example", "danqz@p4-s.example"),
             ("eveqz@p5-s.example", "finqz@p5-s.example")]
    rows = msg_rows([("news@n-s.example", "Newsletter", [frm for frm, _ in pairs])], start=100)
    for n, (frm, to) in enumerate(pairs):
        rows += msg_rows([(frm, "Urgent request", [to, to])], start=10 * n)
    js, _ = report(one_case(tmp_path, rows, name="colleague"))
    urgent = [(c["sender"], c["units"]) for c in camps(js) if c["template"] == "urgent request"]
    assert urgent == [("<recipient address>@<rcpt-org-domain>", 10)]
    # A lure From recipient addresses taken at random, a few of them by chance in the recipient's own organization
    # (two sharing the local part 'info'), stays one campaign.
    rows += msg_rows([("info@p1-s.example", "Shared document for you", ["kimqz@p1-s.example"]),
                      ("info@p2-s.example", "Shared document for you", ["leeqz@p2-s.example"]),
                      ("anaqz@p3-s.example", "Shared document for you", ["finqz@p5-s.example"]),
                      ("carqz@p4-s.example", "Shared document for you", ["bobqz@p3-s.example"]),
                      ("eveqz@p5-s.example", "Shared document for you", ["danqz@p4-s.example"])], start=200)
    js, _ = report(one_case(tmp_path, rows, name="colleague2"))
    shared = [(c["sender"], c["units"]) for c in camps(js) if c["template"] == "shared document for you"]
    assert shared == [("<recipient address>@<several domains>", 5)]


# ----- fifth review: n/a -------------------------------------------------------------------------------------------

def test_languages_and_locales_without_an_email_column_show_recipients_as_na(tmp_path):
    # Problem 11: languages.csv, locales.csv and the report JSON showed 'recipients 0' with no email column.
    hb = [h for h in HEADER if h != "email"]
    keep = [HEADER.index(h) for h in hb]
    rows = msg_rows([("s@x.example", "Hello there", [f"u{i}@na{i % 2}.example" for i in range(6)])])
    root = one_case(tmp_path, [[r[i] for i in keep] for r in rows], header=hb)
    js, _ = report(root, "--no-recipient-column")
    assert [r["recipients"] for r in js["targeting"]["languages"]] == [None]
    assert [r["recipients"] for r in js["targeting"]["locales"]["top"]] == [None]
    assert js["targeting"]["locales"]["not_evaluable_columns"] == {"recipients": "no email column in the exports"}
    for name in ("languages.csv", "locales.csv"):
        with open(results(root) / name, encoding="utf-8", newline="") as f:
            head, *body = list(csv.reader(f))
        i = head.index("recipients (n/a: no email column in the exports)")
        assert [r[i] for r in body] == [""], name
    # With the column, the counts are there.
    js2, _ = report(one_case(tmp_path, rows, name="with"))
    assert [r["recipients"] for r in js2["targeting"]["languages"]] == [6]
