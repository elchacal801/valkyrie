"""Tests for the privacy gaps of the final verification: recipient addresses written out in defanged or spelled-out
forms, names inside longer words and in colleague lures, honorifics, look-alike capitals, indicator domains, the
recipient column and the model transcript.

All inputs are SYNTHETIC: activity CSVs are built inline in the documented Email Activity column order (none is a
capture of real SendGrid output), the addresses use reserved example domains or made-up names, and model answers
come from a fake HTTP server on 127.0.0.1 in this file, never from a real model.
"""

import json
import threading
from http.server import ThreadingHTTPServer

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import privacy  # noqa: E402
from tests.test_valkyrie_ir_privacy import (  # noqa: E402
    HEADER, OK, T0, FakeModel, ev, export, msg_rows, names_of, new_case, one_case, read, report, results, run_model,
    sent, shareable, write_csv)
from tests.test_valkyrie_ir_privacy import fake_model  # noqa: E402, F401 (a fixture)

FORMS = ["contact jo at harbourline dot example", "Reply to jo @ harbourline . example", "jo%2540harbourline.example",
         "jo=40harbourline.example", "jd at bücher dot example", "write to q at gmail dot com",
         "ed (at) gmail (punto) com", "reported by hr[@]northgate[.]example", "also it (@) harbourline.example",
         "info(@)northgate(.)example", "karin[.]moreno[@]harbourline[.]example",
         "karin dot moreno at harbourline dot example", "hr at northgate dot example", "security[@]solmar[.]example",
         "info{@}northgate{.}example", "jo [at] harbourline [dot] example", "Hello. jo at harbourline.example. Bye",
         # the second verification: angle brackets and HTML character references
         "Contact hr<at>northgate<dot>example today", "Write to jo&#64;harbourline&#46;example",
         "Mail jo&commat;harbourline&period;example", "hr <@> northgate <.> example",
         "jo&#x40;harbourline&#x2E;example", "karin<.>moreno<at>harbourline<.>example", "jo%40harbourline%2eexample",
         "jo&#64harbourline&#46example"]
RCPTS = ["jo@harbourline.example", "jd@bücher.example", "q@gmail.com", "ed@gmail.com", "hr@northgate.example",
         "it@harbourline.example", "info@northgate.example", "karin.moreno@harbourline.example",
         "security@solmar.example"]


# ----- addresses written out ---------------------------------------------------------------------------------------

def test_recipient_addresses_written_out_in_any_form_are_masked_found_by_the_gate_and_refused_as_answers():
    names = names_of(*RCPTS, consumer=("gmail.com",))
    gate = names.gate()
    for text in FORMS:
        shown, _ = names.mask(text)
        assert "<email>" in shown, text
        assert not any(x in privacy.normalize(shown) for x in ("harbourline", "northgate", "gmail", "solmar",
                                                               "bücher")), (text, shown)
        assert set(gate.address_lines(privacy.normalize(text))) == {1}, text
        assert gate.answer(text)[1] is True, text
        assert privacy.redact(text, names.keys) != text, text
    # An address that is not a recipient's: tight forms of '@' are e-mail-like whatever the address, word forms are
    # left alone unless they read as a recipient address.
    assert names.mask("write to sales[@]vendor[.]example now")[0] == "write to <email> now"
    assert gate.answer("write to sales (at) vendor (dot) example")[0] == "write to <email>"
    for text in ("Look at this dot com bubble", "Lunch @ noon. Bring snacks", "login at 203.0.113.5",
                 "seen at login.vendor.example"):
        assert names.mask(text)[0] == text and gate.answer(text) == (text, False)


def test_the_address_reader_takes_linear_time_on_long_runs_of_separators():
    names = names_of(*RCPTS)
    import time
    for text in ("a . " * 20000, "a dot " * 20000, "a at " * 20000, "a@b. " * 20000, "a [.] " * 20000,
                 "%" + "25" * 30000 + "40"):
        t0 = time.monotonic()
        privacy.find_addresses(privacy.normalize(text), names.keys)
        assert time.monotonic() - t0 < 2, text[:20]


def test_spelled_out_recipient_addresses_in_subjects_become_email_everywhere(tmp_path):
    # Privacy problem 3: 'jo at harbourline dot example' and 'jo @ harbourline . example' were shown verbatim in
    # subjects.csv, the Markdown, campaigns.csv and the enrichment questions.
    others = ["anna.adler@northgate.example", "ben.baker@silverbay.example", "carla.castro@lumenpay.example",
              "david.evans@solmar.example"]
    root = one_case(tmp_path, msg_rows([
        ("hello@notice.example", "Hello", ["jo@harbourline.example"]),
        ("billing@pay-notice.example", "Payment confirmation - contact jo at harbourline dot example", others),
        ("billing@pay-notice.example", "Reply to jo @ harbourline . example", others[:1]),
        ("billing@pay-notice.example", "Write to jo%2540harbourline.example or jo=40harbourline.example",
         others[1:2])]))
    js, md = report(root)
    exp = export(root)
    text = shareable(root)
    for bad in ("jo at harbourline", "jo @ harbourline", "jo%2540", "jo=40"):
        assert bad not in text, bad
    subj = {r["subject"] for r in read(results(root) / "subjects.csv")}
    assert "Payment confirmation - contact <email>" in subj and "Reply to <email>" in subj
    assert any("<email>" in r["example_subject"] for r in read(exp / "subjects.csv"))


def test_defanged_recipient_addresses_in_analyst_answers_refuse_the_import(tmp_path, capsys):
    # Enrichment problem 1: hr[@]northgate[.]example and similar forms were imported (exit 0) and shown in the
    # report's §9.2, the JSON and enriched_domains.csv.
    root = one_case(tmp_path, msg_rows([("b@x-e.example", "Invoice", ["hr@northgate.example", "info@northgate.example",
                                                                       "karin.moreno@harbourline.example"])]))
    exp = export(root)
    cols = ["key", "organization", "description", "sector", "hq_country", "confidence", "notes"]

    def answer(name, desc, notes=""):
        p = write_csv(exp / "filled" / name, [["northgate.example", "Northgate", desc, "other", "", "low", notes]],
                      cols)
        return main(["sendgrid", "enrich-import", str(root), str(exp), "--files", p.name, "--enriched-by", "t"])
    for desc in ("Phishing reported by hr[@]northgate[.]example", "hr(@)northgate.example",
                 "info{@}northgate{.}example", "karin dot moreno at harbourline dot example",
                 "hr at northgate dot example", "karin[.]moreno[@]harbourline[.]example",
                 "hr [at] northgate [dot] example"):
        assert answer("domains-1.csv", desc) == 3, desc
        err = capsys.readouterr().err
        assert "domains-1.csv line 2: description holds a recipient address" in err, desc
        assert "northgate[" not in err and "karin" not in err, desc
    assert answer("domains-2.csv", "Synthetic firm", "replies to sales[@]vendor-q[.]example") in OK
    imp = sorted((root / "analysis" / "valkyrie" / "enrichment").glob("import-*"))[-1]
    assert read(imp / "domains.csv")[0]["notes"] == "replies to <email>"
    report(root)
    assert "hr[@]" not in shareable(root) and "karin" not in shareable(root)


class DefangModel(FakeModel):
    """A fake model on 127.0.0.1 whose domain answers name a recipient address written defanged."""

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        FakeModel.seen.append(body)
        rows = json.loads(body["messages"][1]["content"].split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
        answers = [{"key": r["key"], "organization": "Acme", "sector": "other", "hq_country": "", "confidence": "low",
                    "description": f"Synthetic firm; general inquiries go to info[@]{r['key'].replace('.', '[.]')}",
                    "notes": "or write to hr at northgate dot example"} for r in rows if "template" not in r]
        data = json.dumps({"choices": [{"message": {"content": json.dumps({"answers": answers})}}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def test_defanged_recipient_addresses_in_model_answers_are_rejected_and_never_kept(tmp_path, monkeypatch, capsys):
    FakeModel.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), DefangModel)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        root = one_case(tmp_path, msg_rows([("b@x-e.example", "Invoice", ["hr@northgate.example",
                                                                           "info@northgate.example"])]))
        exp = export(root)
        monkeypatch.setenv("VALKYRIE_LLM_API_KEY", "sk-test-placeholder")
        assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                     f"http://127.0.0.1:{srv.server_address[1]}/v1", "--model", "m", "--only", "domains"]) == 1
    finally:
        srv.shutdown()
    assert "rejected" in capsys.readouterr().err
    kept = "".join(p.read_text(encoding="utf-8") for p in exp.rglob("*") if p.is_file() and p.parent != exp)
    assert "info[@]" not in kept and "hr at northgate" not in kept
    report(root)
    assert "info[@]" not in shareable(root)


def test_a_note_holding_a_spelled_out_recipient_address_is_redacted_and_refusals_name_the_field(tmp_path,
                                                                                              monkeypatch, capsys):
    # Privacy problem 8: a note 'reported by tina.turner at harbourline.example' refused every later report, also
    # after the note was corrected, and the refusal named a line in a deleted file.
    root = one_case(tmp_path, msg_rows([("b@x-e.example", "Invoice", ["tina.turner@harbourline.example",
                                                                       "u1@other-e.example"])]))
    assert main(["evidence", "annotate", str(root), "1", "--note",
                 "reported by tina.turner at harbourline.example"]) == 0
    js, md = report(root)
    assert js["evidence"][0]["note"] == "reported by <email>"
    assert "tina.turner at" not in shareable(root)
    # When an address does reach an output, the refusal names where, never the value. Evidence details pass two
    # layers (redact, then withholding through the gate's clean); both are switched off to reach the gate itself.
    monkeypatch.setattr(privacy, "redact", lambda s, keys=None: s)
    from valkyrie_ir.sendgrid import analyze
    monkeypatch.setattr(analyze.privacy, "redact", lambda s, keys=None: s)
    monkeypatch.setattr(analyze, "_redact_tree", lambda v, *a, **k: v)
    capsys.readouterr()
    assert main(["sendgrid", "report", str(root)]) == 3
    err = capsys.readouterr().err
    assert "privacy gate:" in err and "tina" not in err and "harbourline" not in err
    assert "(row " in err or "(evidence[0]." in err or "(line " in err


# ----- names -------------------------------------------------------------------------------------------------------

def test_colleague_and_own_names_inside_longer_words_and_colleague_lures_are_masked(tmp_path,
                                                                                     fake_model,  # noqa: F811
                                                                                     monkeypatch):
    # Privacy problems 2 and 4: jsmithceo@gmail.com, 'jsmithdocs', 'noreplytinaturner', 'Tina M. Turner' and a
    # colleague's first name were shown in subjects, senders, campaigns and the questions sent to the model.
    carla = ["carla.castro@harbourline.example"]
    root = one_case(tmp_path, msg_rows([
        ("hello@notice.example", "Hello", ["jsmith@harbourline.example", "tina.turner@harbourline.example"]),
        ("jsmithceo@gmail.com", "Urgent wire transfer", carla),
        ("share@docs-n.example", "jsmithdocs: new shared folder", carla),
        ("notice@acct-n.example", "noreplytinaturner account notice", ["tina.turner@harbourline.example"]),
        ("share@docs-n.example", "Tina M. Turner sent you a document", carla),
        ("share@docs-n.example", "Tina shared a file with you", carla),
        ("bulk@news-n.example", "Newsletter from tinaturnerfans", [f"u{i}@org{i}-n.example" for i in range(5)])]))
    js, md = report(root)
    subj = {r["subject"] for r in read(results(root) / "subjects.csv")}
    assert {"<rcpt-mailbox>docs: new shared folder", "noreply<rcpt-name> account notice",
            "<rcpt-name> M. <rcpt-name> sent you a document", "<rcpt-name> shared a file with you",
            "Newsletter from <rcpt-name>fans"} <= subj
    senders = {r["from_addr"] for r in js["summary"]["inventories"]["senders"]["top"]}
    assert "<rcpt-mailbox>ceo@gmail.com" in senders
    assert run_model(root, fake_model, monkeypatch) in OK
    for text in (shareable(root), sent()):
        assert "jsmith" not in text and "tinaturner" not in text and "tina m" not in text and "tina shared" not in text


def test_names_before_honorifics_look_alike_capitals_unicode_hyphens_and_german_spellings_are_masked(tmp_path):
    # Privacy problems 5 and 9.
    carla = ["carla.castro@harbourline.example"]
    root = one_case(tmp_path, msg_rows([
        ("support@account-notice.example", "山田太郎様 お支払いのご確認", ["yamada.taro@yahoo.co.jp"]),
        ("hello@notice.example", "Hello", ["tina.turner@harbourline.example", "juergen.mueller@alpenwerk.example"]),
        ("share@docs-n.example", "ТINA ТURNER sent you a file", carla),
        ("share@docs-n.example", "Tina‐Turner sent you a file", carla),
        ("share@docs-n.example", "Jürgen Müller hat Ihnen eine Datei gesendet", carla)]))
    report(root)
    exp = export(root)
    subj = {r["subject"] for r in read(results(root) / "subjects.csv")}
    assert {"<rcpt-name>様 お支払いのご確認", "<rcpt-name> <rcpt-name> sent you a file",
            "<rcpt-name>‐<rcpt-name> sent you a file", "<rcpt-name> <rcpt-name> hat Ihnen eine Datei gesendet"} \
        <= subj
    rows = read(exp / "subjects.csv")
    jp = [r for r in rows if "様" in r["template"]]
    assert jp and all("山田" not in r["example_subject"] and "山田" not in r["template"] for r in jp)
    assert not any("山田" in r.get("example_subject", "") for r in read(results(root) / "campaigns.csv"))
    text = shareable(root)
    assert "山田" not in text and "jürgen" not in text and "тina" not in text


def test_indicator_domains_stay_readable_and_personalized_hosts_are_masked(tmp_path):
    # Analyst problem: a link host and a sender domain whose labels equal some recipients' mailbox names were masked
    # (and flagged 'recipient details masked'); with millions of recipients most indicator domains would be.
    roles = ["info", "support", "billing", "accounts", "admin", "security", "service"]
    rcpts = [f"{r}@org{i}-a.example" for i in range(6) for r in roles] + [f"synthetic-{i}@gmail.com" for i in range(9)]
    rows = msg_rows([("billing@accounts-payable.example", "Your invoice is ready", rcpts),
                     ("x@y-a.example", "Hello", ["tina.turner@harbourline.example", "jsmith@harbourline.example"])])
    n = 5000
    for i, r in enumerate(rcpts):
        if i % 3 == 0:
            rows.append(ev(T0 + n, n, "click", r, "x", "billing@accounts-payable.example",
                           url="https://security-service.example/login"))
            n += 1
    # Hosts made for one recipient: their names and domain in it are masked.
    rows.append(ev(T0 + n, n, "click", "tina.turner@harbourline.example", "x", "x@y-a.example",
                   url="https://tina-portal.harbourline.example.evil-a.example/x"))
    rows.append(ev(T0 + n + 1, n + 1, "click", "jsmith@harbourline.example", "x", "x@y-a.example",
                   url="https://jsmith-docs.evil-b.example/x"))
    root = one_case(tmp_path, rows)
    js, md = report(root)
    links = {r["url_domain"]: r for r in read(results(root) / "link_domains.csv")}
    assert "security-service.example" in links and links["security-service.example"]["idn_flags"] == ""
    assert {"<rcpt-name>-portal.<rcpt-domain>.evil-a.example", "<rcpt-mailbox>-docs.evil-b.example"} <= set(links)
    assert all(links[h]["idn_flags"] == "recipient details masked" for h in links if "<rcpt-" in h)
    senders = {r["from_addr"] for r in js["summary"]["inventories"]["senders"]["top"]}
    assert any(s.endswith("@accounts-payable.example") for s in senders)
    assert "`security-service[.]example`" in md and "@accounts-payable.example`" in md
    assert "<rcpt-mailbox>-<rcpt-mailbox>" not in md and "<rcpt-mailbox>-payable" not in md


# ----- the recipient column ----------------------------------------------------------------------------------------

def test_without_a_recipient_column_report_and_enrichment_refuse_unless_acknowledged(tmp_path, capsys,
                                                                                      fake_model,  # noqa: F811
                                                                                      monkeypatch):
    # Privacy problem 1: an export whose recipient column has a header the tool does not map left the name set empty;
    # self-spoofed From addresses (recipient addresses) were shown in full and the report said every output was
    # checked. The header used here is SYNTHETIC and deliberately not an alias of the recipient field.
    header = [("column_q7" if h == "email" else h) for h in HEADER]
    rows = msg_rows([("tina.turner@harbourline.example", "Your mailbox is full", ["tina.turner@harbourline.example"]),
                     ("billing@notice-q.example", "Invoice", ["tina.turner@harbourline.example"])])
    root = new_case(tmp_path, [("activity.csv", rows, header)])
    capsys.readouterr()
    exp_dir = root / "analysis" / "valkyrie" / "enrichment" / "export-x"
    for argv in (["sendgrid", "report", str(root)], ["sendgrid", "enrich-export", str(root)],
                 ["sendgrid", "enrich-run", str(root), str(exp_dir), "--provider", "openai-compatible",
                  "--base-url", fake_model + "/v1", "--model", "m"],
                 ["sendgrid", "enrich-import", str(root), str(exp_dir), "--enriched-by", "t"]):
        assert main(argv) == 3, argv
        err = capsys.readouterr().err
        assert "evidence 1 has no column mapped to the recipient field 'email'" in err, argv
        assert "--map COLUMN=email" in err and "--no-recipient-column" in err, argv
    assert not list((root / "reports").glob("*")) and FakeModel.seen == []
    # Acknowledged: every From local part is masked and the report says that masking was off.
    assert main(["sendgrid", "report", str(root), "--no-recipient-column"]) in OK
    assert "recipient masking is off for evidence 1" in capsys.readouterr().err
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text(encoding="utf-8"))
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text(encoding="utf-8")
    assert js["privacy"] == {"recipient_addresses_checked": 0, "evidence_without_recipient_column": [1],
                             "recipient_masking": "off", "from_local_parts_masked": True}
    assert "**Recipient masking was off** for evidence 1" in md and "`<masked>`" in md
    senders = {r["from_addr"] for r in js["summary"]["inventories"]["senders"]["top"]}
    assert senders == {"<masked>@harbourline.example", "<masked>@notice-q.example"}
    assert main(["sendgrid", "enrich-export", str(root), "--no-recipient-column"]) in OK
    exp = sorted((root / "analysis" / "valkyrie" / "enrichment").glob("export-*"))[-1]
    assert {r["sender"] for r in read(exp / "subjects.csv")} <= {"<masked>@harbourline.example",
                                                                 "<masked>@notice-q.example"}
    assert "tina.turner" not in shareable(root)


def test_with_one_export_without_a_recipient_column_masking_is_partial_and_the_count_is_stated(tmp_path, capsys):
    header = [("column_q7" if h == "email" else h) for h in HEADER]
    a = msg_rows([("x@y-q.example", "Hello", ["kimqzw@harbourline.example", "u1@other-q.example"])])
    b = msg_rows([("kimqzw@harbourline.example", "Invoice", ["lee@harbourline.example"])], start=100)
    root = new_case(tmp_path, [("a.csv", a, HEADER), ("b.csv", b, header)])
    assert main(["sendgrid", "report", str(root)]) == 3
    assert "evidence 2 has no column mapped" in capsys.readouterr().err
    assert main(["sendgrid", "report", str(root), "--no-recipient-column"]) in OK
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text(encoding="utf-8"))
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text(encoding="utf-8")
    assert js["privacy"]["recipient_masking"] == "partial" and js["privacy"]["recipient_addresses_checked"] == 2
    assert "checked for the case's 2 recipient address(es)" in md and "for evidence 2" in md
    assert "kimqzw" not in shareable(root)


def test_the_preamble_states_how_many_recipient_addresses_the_gate_checked(tmp_path):
    root = one_case(tmp_path, msg_rows([("x@y-q.example", "Hello", ["a1@one-q.example", "a2@one-q.example",
                                                                     "a3@two-q.example"])]))
    js, md = report(root)
    assert js["privacy"]["recipient_addresses_checked"] == 3 and js["privacy"]["recipient_masking"] == "on"
    assert "every output was checked for the case's 3 recipient address(es) before it was kept" in md
    assert "Recipient masking was off" not in md


# ----- enrich-run feedback and transcript ----------------------------------------------------------------------------

class TrickModel(FakeModel):
    """A fake model on 127.0.0.1. Mode 'badvocab': the first subject answer's intent and an extra answer's key hold
    recipient names and an address written out. Mode 'escaped': every subject answer's notes hold a recipient address
    and name with JSON escapes in the model's text."""
    mode = "badvocab"

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        FakeModel.seen.append(body)
        rows = json.loads(body["messages"][1]["content"].split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
        answers = [{"key": r["key"], "language": "English", "translation_en": "t", "intent": "credential phishing",
                    "impersonated_brand": "", "theme": "x", "confidence": "low", "notes": ""} for r in rows]
        if TrickModel.mode == "badvocab":
            answers[0]["intent"] = "Tina Turner jsmith maria.garcia5"
            answers.append(dict(answers[0], key="tina.turner at harbourline.example", intent="credential phishing"))
            text = json.dumps({"answers": answers})
        else:
            for a in answers:
                a["notes"] = "NOTE"
            text = json.dumps({"answers": answers}).replace(
                "NOTE", "reply to jsmith\\u0040harbourline.example, signed T\\u0069na Turner")
        data = json.dumps({"choices": [{"message": {"content": text}}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.mark.parametrize("mode", ["badvocab", "escaped"])
def test_retry_feedback_and_the_transcript_never_carry_what_the_model_wrote_about_recipients(tmp_path, monkeypatch,
                                                                                             mode):
    # Privacy problems 6 and 7: the retry quoted the model's keys and vocabulary values (a recipient address written
    # 'name at domain', names) back to the model and into the transcript; JSON-escaped addresses and names in replies
    # were kept in the transcript.
    FakeModel.seen = []
    TrickModel.mode = mode
    srv = ThreadingHTTPServer(("127.0.0.1", 0), TrickModel)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        root = one_case(tmp_path, msg_rows([
            ("hello@notice-t.example", "Hello", ["jsmith@harbourline.example", "tina.turner@harbourline.example",
                                                 "maria.garcia5@harbourline.example"]),
            ("billing@pay-t.example", "Invoice overdue", ["u1@other-t.example", "u2@other2-t.example"])]))
        exp = export(root)
        monkeypatch.setenv("VALKYRIE_LLM_API_KEY", "sk-test-placeholder")
        assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                     f"http://127.0.0.1:{srv.server_address[1]}/v1", "--model", "m", "--only", "subjects"]) in OK
    finally:
        srv.shutdown()
    requests = privacy.normalize(json.dumps([b["messages"][1]["content"] for b in FakeModel.seen],
                                            ensure_ascii=False))
    tr = privacy.normalize(privacy.json_unescape(next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8")))
    for text in (requests, tr):
        for bad in ("tina", "jsmith", "garcia", "harbourline.example"):
            assert bad not in text, (mode, bad)
    if mode == "badvocab":
        assert "intent is not one of the allowed values" in requests
        assert "an answer has a key that is not one of the rows sent" in requests
    else:
        assert "reply to <email>, signed <rcpt-name>" in tr


# ----- cost of the lookups -----------------------------------------------------------------------------------------

def _best(fn, reps=3):
    import time
    best = float("inf")
    for _ in range(reps):
        t0 = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t0)
    return best


def test_colleague_lookups_do_not_grow_with_the_number_of_domains_that_share_a_name():
    # Verification problem: the colleague lookup walked every domain where a common first name occurs, so a lure
    # sent to one organization cost 34 ms at 100,000 organization domains (0.03 ms before) and the 1M-row report took
    # 3-4 times as long. SYNTHETIC names at reserved .example domains.
    def per_subject(domains):
        recs = [(f"{f}.last{i}x{k % 97}@org{k}.example", f"org{k}.example", f"org{k}.example", False)
                for k in range(domains) for i, f in enumerate(("anna", "maria", "john", "david", "laura"))]
        names = privacy.Names(recs)
        subjects = [(f"Anna Smith, please review invoice {k}", k) for k in range(200)]
        return _best(lambda: [names.mask(s, own=(k * 5,), orgs={f"org{k}.example"}) for s, k in subjects]) / 200
    small, big = per_subject(400), per_subject(16000)
    assert big < 3 * small + 0.0002, (small, big)


def test_long_words_and_long_runs_of_labels_are_read_in_linear_time():
    # Verification problem: every substring of up to 64 characters of each word was looked up (30 ms for one
    # 900-letter word), and a domain written with many ' dot ' separators was read in cubic time (a 9,000-character
    # subject took seconds). SYNTHETIC names at reserved .example domains.
    names = names_of("tina.turner@harbourline.example", "jsmith@harbourline.example", "carla.castro@lumen.example",
                     "anna.adler@lumen.example")
    gate = names.gate()
    word = "q" * 5000 + "tinaturner" + "z" * 5000
    shown, _ = names.mask("Hello " + word, own=(2,), orgs={"lumen.example"})
    assert shown == "Hello " + "q" * 5000 + "<rcpt-name>" + "z" * 5000
    assert _best(lambda: names.mask("Hello " + word, own=(2,), orgs={"lumen.example"})) < 0.1
    assert _best(lambda: gate.mask_value("Hello " + word)) < 0.1
    for sep in (" dot ", ".", " [.] "):
        short = "Notice " + ("a" + sep) * 1500 + "harbourline" + sep + "example"
        long_ = "Notice " + ("a" + sep) * 6000 + "harbourline" + sep + "example"
        t_short = _best(lambda: (names.mask(short, own=(2,), orgs={"lumen.example"}), gate.mask_value(short)), 1)
        t_long = _best(lambda: (names.mask(long_, own=(2,), orgs={"lumen.example"}), gate.mask_value(long_)), 1)
        assert t_long < 1 and t_long < 8 * t_short + 0.05, (sep, t_short, t_long)
    # The recipient domain at the end of the run is still found.
    assert names.domains_named("Notice " + "a dot " * 3000 + "harbourline dot example") == {"harbourline.example"}


# ----- the second verification: angle brackets and HTML references ------------------------------------------------

class EntityModel(FakeModel):
    """A fake model on 127.0.0.1 whose domain descriptions name recipient addresses written with <at>/<dot> and HTML
    character references."""

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        FakeModel.seen.append(body)
        rows = json.loads(body["messages"][1]["content"].split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
        answers = [{"key": r["key"], "organization": "Acme", "sector": "other", "hq_country": "", "confidence": "low",
                    "description": "General inquiries: hr<at>northgate<dot>example or jo&#64;harbourline&#46;example",
                    "notes": ""} for r in rows if "template" not in r]
        data = json.dumps({"choices": [{"message": {"content": json.dumps({"answers": answers})}}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def test_addresses_written_with_angle_brackets_or_html_references_are_masked_rejected_and_refused(
        tmp_path, monkeypatch, capsys):
    # Verification problem: 'hr<at>northgate<dot>example', 'jo&#64;harbourline&#46;example' and
    # 'jo&commat;harbourline&period;example' were shown in subjects.csv, the Markdown, campaigns.csv and the
    # questions; model and analyst answers holding them were imported.
    others = [f"user.{x}@{x}.example" for x in ("alpha", "beta", "gamma", "delta", "epsilon")]
    subjects = ["Contact hr<at>northgate<dot>example today", "Write to jo&#64;harbourline&#46;example",
                "Mail jo&commat;harbourline&period;example"]
    root = one_case(tmp_path, msg_rows([("hello@notice-h.example", "Hello", ["hr@northgate.example",
                                                                            "jo@harbourline.example"])]
                                       + [(f"billing@pay{i}-h.example", s, others) for i, s in enumerate(subjects)]))
    js, md = report(root)
    exp = export(root)
    subj = {r["subject"] for r in read(results(root) / "subjects.csv")}
    assert {"Contact <email> today", "Write to <email>", "Mail <email>"} <= subj
    assert not any(r["template"].count("&#") for r in read(results(root) / "campaigns.csv"))
    assert any("<email>" in r["example_subject"] for r in read(exp / "subjects.csv"))
    text = shareable(root)
    for bad in ("hr<at>", "jo&#64;", "jo&commat;", "northgate<dot>", "harbourline&#46;"):
        assert bad not in text, bad
    # Model answers holding them are rejected and never kept.
    FakeModel.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), EntityModel)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("VALKYRIE_LLM_API_KEY", "sk-test-placeholder")
        assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                     f"http://127.0.0.1:{srv.server_address[1]}/v1", "--model", "m", "--only", "domains"]) == 1
    finally:
        srv.shutdown()
    assert "rejected" in capsys.readouterr().err
    kept = "".join(p.read_text(encoding="utf-8") for p in exp.rglob("*") if p.is_file() and p.parent != exp)
    assert "hr<at>" not in kept and "jo&#64;" not in kept
    # An analyst answer holding one refuses the import.
    cols = ["key", "organization", "description", "sector", "hq_country", "confidence", "notes"]
    for desc in ("Reported by hr<at>northgate<dot>example", "jo&commat;harbourline&period;example",
                 "hr <@> northgate <.> example"):
        f = write_csv(exp / "filled" / "domains-9.csv", [["northgate.example", "N", desc, "other", "", "low", ""]],
                      cols)
        assert main(["sendgrid", "enrich-import", str(root), str(exp), "--files", f.name, "--enriched-by", "t"]) == 3
        assert "description holds a recipient address" in capsys.readouterr().err
    report(root)
    assert "hr<at>" not in shareable(root) and "jo&#64;" not in shareable(root)
    names = names_of("hr@northgate.example", "jo@harbourline.example")
    for v in ("hr <@> northgate <.> example", "jo&commat;harbourline&period;example"):
        assert names.gate().answer(v)[1] is True, v
    # Text that only looks like one of the forms is left alone.
    for v in ("Meet <at> 5", "a <dot> b", "price &#46; 5", "x < at > y"):
        assert names.mask(v)[0] == v and names.gate().answer(v) == (v, False), v


def test_without_a_recipient_column_the_enrichment_export_says_that_masking_was_off(tmp_path, capsys, monkeypatch,
                                                                                    fake_model):  # noqa: F811
    # Verification problem: with --no-recipient-column the export said 'no recipient addresses' (CLI line and README),
    # export.json did not record that masking was off, and enrich-run --no-import suggested an import command without
    # the option (which exits 3). The header used here is SYNTHETIC and deliberately not an alias of 'email'.
    header = [("column_q7" if h == "email" else h) for h in HEADER]
    rows = msg_rows([("reset@pw-q.example", "Reset for tina.turner at harbourline dot example",
                      ["tina.turner@harbourline.example"]),
                     ("billing@notice-q.example", "Invoice", ["u1@other-q.example"])])
    root = new_case(tmp_path, [("activity.csv", rows, header)])
    capsys.readouterr()
    assert main(["sendgrid", "enrich-export", str(root), "--no-recipient-column"]) in OK
    out = capsys.readouterr().out
    assert "no recipient addresses" not in out
    assert "recipient masking was off for evidence 1, so they can hold recipient addresses and names" in out
    assert "--no-recipient-column --enriched-by" in out and f"{root}/analysis" in out
    exp = sorted((root / "analysis" / "valkyrie" / "enrichment").glob("export-*"))[-1]
    readme = (exp / "README.md").read_text(encoding="utf-8")
    assert "These files contain no recipient addresses" not in readme
    assert "**Recipient masking was off** for evidence 1" in readme and "--no-recipient-column --enriched-by" in readme
    meta = json.loads((exp / "export.json").read_text(encoding="utf-8"))
    assert {k: meta["privacy"][k] for k in ("recipient_addresses_checked", "evidence_without_recipient_column",
                                            "recipient_masking", "from_local_parts_masked")} == {
        "recipient_addresses_checked": 0, "evidence_without_recipient_column": [1], "recipient_masking": "off",
        "from_local_parts_masked": True}
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", "sk-test-placeholder")
    assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                 fake_model + "/v1", "--model", "m", "--no-import", "--no-recipient-column"]) in OK
    hint = [x for x in capsys.readouterr().out.splitlines() if "To import these answers" in x]
    assert hint and " --no-recipient-column --files " in hint[0]
    cmd = hint[0].split("To import these answers: valkyrie-ir ", 1)[1].replace('"..."', "t").split()
    assert main(cmd) in OK
    # A hosted endpoint is refused without --allow-external, saying that masking is off (no name is resolved and
    # nothing is sent: the endpoint is read as not local).
    from valkyrie_ir.sendgrid import llm
    monkeypatch.setattr(llm, "_is_local", lambda url: False)
    assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                 "https://llm.invalid/v1", "--model", "m", "--no-recipient-column"]) == 3
    refusal = [x for x in capsys.readouterr().err.splitlines() if x.startswith("error:")]
    assert len(refusal) == 1 and ("recipient masking is off for evidence 1, so they can hold recipient addresses and "
                                  "names") in refusal[0] and "no recipient addresses" not in refusal[0]
    # With the column mapped, the README states how many addresses the gate checked.
    root2 = one_case(tmp_path, rows, name="case2")
    exp2 = export(root2)
    assert ("These files contain no recipient addresses: the privacy gate checked them for the case's 2 recipient "
            "address(es)") in (exp2 / "README.md").read_text(encoding="utf-8")
    assert json.loads((exp2 / "export.json").read_text(encoding="utf-8"))["privacy"]["recipient_masking"] == "on"


def test_mixed_spellings_middle_names_one_letter_parts_and_initials_are_masked_in_text_sent_widely(tmp_path):
    # Verification problem: in subjects sent to more than three organizations, 'Juergen Schäfer', 'Jürgen Schaefer',
    # 'Tina Marie Turner', 'Anna O'Brien', 'K-Tanaka' and 'Turner T.' were shown verbatim in subjects.csv and in the
    # questions sent to a model. SYNTHETIC names at reserved .example domains.
    others = [f"user.{x}@{x}.example" for x in ("alpha", "beta", "gamma", "delta", "epsilon")]
    subjects = {"Juergen Schäfer sent you a file": "<rcpt-name> <rcpt-name> sent you a file",
                "Jürgen Schaefer approved it": "<rcpt-name> <rcpt-name> approved it",
                "Tina Marie Turner sent you a file": "<rcpt-name> Marie <rcpt-name> sent you a file",
                "Anna O'Brien shared a document": "<rcpt-name> <rcpt-name> shared a document",
                "Approval needed by K-Tanaka": "Approval needed by <rcpt-name>-<rcpt-name>",
                "Message from Turner T.": "Message from <rcpt-name> <rcpt-name>.",
                # controls: masked before, and words that only look like the new forms
                "Tina M. Turner sent it": "<rcpt-name> M. <rcpt-name> sent it",
                "K. Tanaka sent it": "<rcpt-name>. <rcpt-name> sent it",
                "Tina and Turner sent it": "Tina and Turner sent it",
                "You will be young again": "You will be young again"}
    root = one_case(tmp_path, msg_rows(
        [("hello@notice-n.example", "Hello", ["tina.turner@harbourline.example", "jürgen.schäfer@alpenwerk.example",
                                              "kenji_tanaka@northgate.example", "anna.o-brien@solmar.example",
                                              "will.young@lumen-n.example"])]
        + [(f"share{i}@docs{i}-n.example", s, others) for i, s in enumerate(subjects)]))
    report(root)
    exp = export(root)
    shown = {r["subject"] for r in read(results(root) / "subjects.csv")}
    assert set(subjects.values()) <= shown, set(subjects.values()) - shown
    asked = {r["example_subject"] for r in read(exp / "subjects.csv")}
    assert set(subjects.values()) <= asked, set(subjects.values()) - asked
    text = shareable(root)
    for bad in ("juergen", "jürgen", "schaefer", "schäfer", "tina marie", "o'brien", "k-tanaka", "turner t."):
        assert bad not in text, bad
    names = names_of("anna.o-brien@solmar.example", "kenji_tanaka@northgate.example", *others)
    orgs = {o.split("@")[1] for o in others}
    for v, want in (("O'Brien, Anna", "<rcpt-name>, <rcpt-name>"), ("Anna O’Brien", "<rcpt-name> <rcpt-name>"),
                    ("Anna O-Brien", "<rcpt-name> <rcpt-name>"), ("Anna OBrien", "<rcpt-name> <rcpt-name>"),
                    ("K_Tanaka", "<rcpt-name>_<rcpt-name>"), ("Tanaka, K.", "<rcpt-name>, <rcpt-name>.")):
        assert names.mask(v, orgs=orgs)[0] == want, v
        assert names.gate().mask_value(v)[0] == want, v
    assert privacy.spellings("jürgen.schäfer") == ["jurgen.schafer", "juergen.schaefer", "jurgen.schaefer",
                                                   "juergen.schafer"]
