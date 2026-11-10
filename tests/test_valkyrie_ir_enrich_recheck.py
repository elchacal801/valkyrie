"""Regression tests for the enrichment findings of the re-check of 42e463f: recipient names and addresses split across
the text parts of a model reply (also outside the answers' JSON, and in a reply too long to keep whole), invisible
characters inside a recipient name in model and analyst answers, and enrich-run and enrich-import with recipient
masking off (--no-recipient-column).

All inputs are SYNTHETIC: activity CSVs are built inline in the documented Email Activity column order (none is a
capture of real SendGrid output), the addresses use reserved example domains and made-up names, and model replies
come from fake HTTP servers on 127.0.0.1 in this file or in test_valkyrie_ir_privacy.py, never from a real model.
"""

import json
import shlex
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import enrich, llm, privacy  # noqa: E402
from tests.test_valkyrie_ir_privacy import (  # noqa: E402
    HEADER, OK, FakeModel, export, msg_rows, names_of, new_case, one_case, read, report)
from tests.test_valkyrie_ir_privacy import fake_model  # noqa: E402, F401 (a fixture)

RCPTS = ["karin.moreno@harbourline.example", "tina.turner@harbourline.example", "jo@harbourline.example",
         "u1@other-q.example", "u2@other-q.example"]
NO_EMAIL = [("column_q7" if h == "email" else h) for h in HEADER]   # SYNTHETIC: not an alias of the recipient field
D_HEAD = ["key", "organization", "description", "sector", "hq_country", "confidence", "notes"]
API_KEY = "sk-test-placeholder"


def case_rows():
    return msg_rows([("billing@notice-q.example", "Invoice overdue", RCPTS),
                     ("it@helpdesk-q.example", "Your mailbox is full", RCPTS[:3])])


def store(root, sql):
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


def audit(root, command):
    return [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text(encoding="utf-8").splitlines()
            if json.loads(x)["command"] == command]


def records(exp):
    return [json.loads(x) for x in sorted(exp.glob("llm-*/transcript.jsonl"))[-1].read_text(encoding="utf-8")
            .splitlines()]


def kept_text(recs, provider="openai-compatible") -> str:
    """Everything the transcript records keep, normalized, with JSON escapes decoded, and with each response's text
    parts also joined as the answers are read from them."""
    out = []
    for r in recs:
        out.append(json.dumps(r, ensure_ascii=False))
        resp = r.get("response")
        if isinstance(resp, dict):
            try:
                out.append(llm._text(provider, resp))
            except ValueError:
                pass
        if isinstance(r.get("response_start"), str):
            out.append(r["response_start"].replace('"}, {"type": "text", "text": "', ""))
    return privacy.normalize(privacy.json_unescape("\n".join(out)))


def errors(err: str) -> list[str]:
    return [x for x in err.splitlines() if x.startswith("error:")]


# ----- a fake model that splits its text into parts ------------------------------------------------------------------

class SplitModel(BaseHTTPRequestHandler):
    """An OpenAI-compatible endpoint on 127.0.0.1 that answers every domain row validly and sends its text as a list
    of parts, as ``mode`` says (see do_POST)."""
    mode = "prefix_split"
    seen: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        SplitModel.seen.append(body)
        rows = json.loads(body["messages"][1]["content"].split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
        answers = [{"key": r["key"], "organization": "O", "description": "d", "sector": "other", "hq_country": "",
                    "confidence": "low", "notes": ""} for r in rows]
        mode = SplitModel.mode
        if mode == "invisible":   # a soft hyphen and a zero-width space inside recipient names
            for a in answers:
                a["description"], a["notes"] = "kar\u00adin moreno", "Tina Tur\u200bner"
        if mode == "long_split":   # valid answers, a name in a note, and a reply padded past 256K characters
            answers[0]["notes"] = "Seen by Karin Moreno"
            answers[0]["pad"] = "x" * (llm.TRANSCRIPT_REPLY_CHARS + 10_000)
        text = json.dumps({"answers": answers})
        parts = {
            # a name and an address split across parts before the answers' JSON
            "prefix_split": lambda: ["Note: I believe Karin Mo", "reno (karin.mor",
                                     "eno at harbourline.example) asked. " + text],
            # the same kind of text and no JSON at all
            "partsname": lambda: ["Note: Karin Mo", "reno wrote to karin.mo", "reno at harbourline.example"],
            # the name split inside the answers' JSON of a long reply
            "long_split": lambda: [text[:text.index("Karin Mo") + 8], text[text.index("Karin Mo") + 8:]],
            # a whole name in one part, which is masked where it is written, and the answers' JSON cut in two
            "kept": lambda: ["Note: Karin Moreno asked. ", text[:30], text[30:]],
            "clean": lambda: [text[:30], text[30:]],
            "invisible": lambda: [text],
        }[mode]()
        data = json.dumps({"choices": [{"message": {"content": [{"type": "text", "text": p} for p in parts]}}]})
        data = data.encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def split_model():
    SplitModel.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), SplitModel)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def run(root, exp, url, monkeypatch, *more):
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", API_KEY)
    monkeypatch.setattr(llm, "_sleep", lambda s: None)
    return main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                 url + "/v1", "--model", "m", *more])


# ----- 1: names and addresses split across text parts -----------------------------------------------------------------

@pytest.mark.parametrize("mode", ["prefix_split", "partsname", "long_split"])
def test_names_and_addresses_split_across_text_parts_never_stay_in_the_transcript(tmp_path, monkeypatch, split_model,
                                                                                  mode):
    # Re-check finding: the transcript kept 'Karin Mo' + 'reno (karin.mor' + 'eno at harbourline.example)' outside the
    # answers' JSON, a reply without JSON verbatim, and a name split in the start of a reply over 256K characters.
    SplitModel.mode = mode
    root = one_case(tmp_path, case_rows())
    exp = export(root)
    rc = run(root, exp, split_model, monkeypatch, "--only", "domains")
    assert rc == (1 if mode == "partsname" else 0)
    recs = records(exp)
    assert recs and len(recs) == len(SplitModel.seen)
    shown = kept_text(recs)
    for bad in ("karin", "moreno", "karin.mor", "mo reno"):
        assert bad not in shown, (mode, bad)
    for r in recs:
        assert r["response"] == "<withheld: holds a recipient address>" and r["response_withheld"], mode
        assert "response_start" not in r
    if mode != "partsname":   # the answers themselves are read and masked as before
        filled = read(next((exp / "filled").glob("domains-*.csv")))
        assert filled and all(r["organization"] == "O" for r in filled)
        notes = [r["notes"] for r in filled if r["notes"]]
        assert notes == (["Seen by <rcpt-name>"] if mode == "long_split" else [])
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("mode", ["kept", "clean"])
def test_a_reply_masked_where_it_is_written_is_kept(tmp_path, monkeypatch, split_model, mode):
    # The counterpart: a name whole inside one part is masked in place, and a reply with nothing to mask is kept as
    # it came, also when its answers' JSON is cut into parts.
    SplitModel.mode = mode
    root = one_case(tmp_path, case_rows())
    exp = export(root)
    assert run(root, exp, split_model, monkeypatch, "--only", "domains") == 0
    recs = records(exp)
    assert recs and all("response_withheld" not in r for r in recs)
    parts = recs[0]["response"]["choices"][0]["message"]["content"]
    if mode == "kept":
        assert parts[0]["text"] == "Note: <rcpt-name> asked. " and recs[0]["response_masked"] == 1
    else:
        assert "response_masked" not in recs[0] and len(parts) == 2
    assert "karin" not in kept_text(recs)


def _parts(provider, parts):
    if provider in ("anthropic", "bedrock", "vertex"):   # Anthropic Messages replies
        return {"content": [{"type": "text", "text": p} for p in parts]}
    if provider == "gemini":
        return {"candidates": [{"content": {"role": "model", "parts": [{"text": p} for p in parts]}}]}
    return {"choices": [{"message": {"content": [{"type": "text", "text": p} for p in parts]}}]}


@pytest.mark.parametrize("provider", ["anthropic", "bedrock", "vertex", "gemini", "openai", "openai-compatible"])
@pytest.mark.parametrize("parts", [
    ["Signed Karin Mo", "reno"],
    ["write to karin.mo", "reno@harbourline.example"],
    ["write to karin.moreno@harbour", "line.example please"],
    ["Tina Tur", "ner, ", '{"answers": []}'],
    ["contact jo at harbour", "line.example"],
    # the name written with JSON escapes in the model's text, split across parts
    ["{\"answers\": [{\"notes\": \"K\\u0061rin Mo", "reno\"}]}"],
])
def test_every_provider_reply_is_read_with_its_parts_joined(provider, parts):
    gate = names_of(*RCPTS).gate()
    rec = llm._transcript_response(_parts(provider, parts), gate, provider)
    assert rec == {"response": "<withheld: holds a recipient address>", "response_masked": 1,
                   "response_withheld": llm.REPLY_WITHHELD}, (provider, parts)
    # A long reply is withheld the same way, its start included.
    pad = parts[:-1] + [parts[-1] + " " + "x" * (llm.TRANSCRIPT_REPLY_CHARS + 1)]
    assert llm._transcript_response(_parts(provider, pad), gate, provider)["response"] == llm.ADDRESS_WITHHELD


def test_the_start_of_a_long_reply_comes_from_the_cleaned_reply():
    gate = names_of(*RCPTS).gate()
    resp = _parts("openai-compatible", ["Note: Karin Moreno asked; write to info@notice-q.example now. ",
                                        "x" * (llm.TRANSCRIPT_REPLY_CHARS + 1)])
    rec = llm._transcript_response(resp, gate, "openai-compatible")
    assert rec["response_truncated"] and rec["response_chars"] > llm.TRANSCRIPT_REPLY_CHARS
    assert "Note: <rcpt-name> asked; write to <email> now. " in rec["response_start"]
    assert rec["response_masked"] == 1 and len(rec["response_start"]) == llm.TRANSCRIPT_REPLY_CHARS // 4
    # The cut itself is checked: a start cut in the middle of a word, so that it ends in a recipient name, is masked.
    cut = llm.TRANSCRIPT_REPLY_CHARS // 4
    head = '{"choices": [{"message": {"content": [{"type": "text", "text": "'
    word = "x" * (cut - len(head) - len(" Karin Moreno"))
    resp = _parts("openai-compatible", [word + " Karin Morenoville " + "y" * llm.TRANSCRIPT_REPLY_CHARS])
    assert json.dumps(resp)[:cut].endswith(" Karin Moreno")
    assert gate.clean("say Karin Morenoville")[0] == "say Karin Morenoville"   # the whole word is not a name
    rec = llm._transcript_response(resp, gate, "openai-compatible")
    assert rec["response_start"].endswith(" <rcpt-name>") and rec["response_masked"] == 1


# ----- 2: invisible characters inside a recipient name ---------------------------------------------------------------

INVISIBLE = ["\u00ad", "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u202e", "\u2066", "\u034f", "\u3164",
             "\ufe0f", "\U000e0041"]


@pytest.mark.parametrize("ch", INVISIBLE)
def test_an_invisible_character_inside_a_recipient_name_does_not_escape_answer_masking(ch):
    # Re-check finding: enrich._clean turned the character into a space before the gate read the value, so
    # 'kar<soft hyphen>in moreno' was kept as 'kar in moreno'.
    gate = names_of(*RCPTS).gate()
    assert enrich._clean(f"Kar{ch}in Mo{ch}reno") == "Karin Moreno"
    for kind, row in (("domains", {"organization": "O", "sector": "other", "confidence": "low"}),
                      ("subjects", {"language": "English", "intent": "unknown", "confidence": "low"})):
        col = "description" if kind == "domains" else "translation_en"
        ok, problems, masked = llm._validate(kind, {"key": "k", **row, col: f"CFO is Kar{ch}in Moreno; sales lead "
                                                                            f"Tina Tur{ch}ner"}, {"k"}, gate)
        assert problems == [] and ok[col] == "CFO is <rcpt-name>; sales lead <rcpt-name>" and masked == 1, (kind, ch)
        # an address written with one is refused as before
        ok, problems, _ = llm._validate(kind, {"key": "k", **row, col: f"jo{ch}@harbour{ch}line.example"}, {"k"},
                                        gate)
        assert ok is None and problems and "holds a recipient address" in problems[0], (kind, ch)
    # Control and line-separator characters still become spaces.
    assert enrich._clean("a\x01b\nc\u2028d\te") == "a b c d e"


def test_model_and_analyst_answers_with_invisible_characters_in_names_are_stored_masked(tmp_path, monkeypatch,
                                                                                        split_model):
    SplitModel.mode = "invisible"
    root = one_case(tmp_path, case_rows())
    exp = export(root)
    assert run(root, exp, split_model, monkeypatch, "--only", "domains") == 0
    filled = read(next((exp / "filled").glob("domains-*.csv")))
    assert filled and {(r["description"], r["notes"]) for r in filled} == {("<rcpt-name>", "<rcpt-name>")}
    assert set(store(root, "SELECT description, notes FROM en_domain")) == {("<rcpt-name>", "<rcpt-name>")}
    js, md = report(root)
    shown = privacy.normalize(json.dumps(js, ensure_ascii=False) + md)
    assert "kar in" not in shown and "tur ner" not in shown and "karin" not in shown and "turner" not in shown
    # An analyst's answer file with the same characters.
    key = read(exp / "domains.csv")[0]["key"]
    path = exp / "filled" / "domains-analyst.csv"
    path.write_text(",".join(D_HEAD) + "\n" + f"{key},O,CFO is Kar\u00adin Moreno; sales lead Tina Tur\u200bner,"
                    f"other,,low,\n", encoding="utf-8")
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "analyst", "--files",
                 path.name]) == 0
    assert store(root, "SELECT description FROM en_domain WHERE import_id = 2") == [
        ("CFO is <rcpt-name>; sales lead <rcpt-name>",)]
    assert main(["verify", str(root)]) == 0


# ----- 3, 5, 6: recipient masking off ---------------------------------------------------------------------------------

def test_with_masking_off_the_refusals_name_what_did_not_happen(tmp_path, capsys, monkeypatch,
                                                                fake_model):  # noqa: F811
    # Re-check finding: every enrichment refusal said 'the run/import was not written ... the report says that
    # masking was off'.
    root = new_case(tmp_path, [("activity.csv", case_rows(), NO_EMAIL)])
    exp_dir = root / "analysis" / "valkyrie" / "enrichment" / "export-x"
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", API_KEY)
    capsys.readouterr()
    for argv, said in (
            (["sendgrid", "enrich-export", str(root)],
             "the enrichment export was not written. Map the recipient column"),
            (["sendgrid", "enrich-run", str(root), str(exp_dir), "--provider", "openai-compatible", "--base-url",
              fake_model + "/v1", "--model", "m"], "; nothing was sent. Map the recipient column"),
            (["sendgrid", "enrich-import", str(root), str(exp_dir), "--enriched-by", "t"],
             "; nothing was imported. Map the recipient column")):
        assert main(argv) == 3, argv
        err = errors(capsys.readouterr().err)
        assert len(err) == 1 and said in err[0], (argv, err)
        assert "evidence 1 has no column mapped to the recipient field 'email'" in err[0]
        assert "--map COLUMN=email" in err[0] and "give --no-recipient-column: " in err[0]
        assert "the report says" not in err[0] and "was not written. To write the" not in err[0]
    assert FakeModel.seen == []
    assert main(["sendgrid", "report", str(root)]) == 3   # the report's own refusal is unchanged
    assert "the report was not written" in capsys.readouterr().err


def test_with_masking_off_the_hosted_endpoint_refusal_says_so(tmp_path, capsys, monkeypatch):
    # Re-check finding: cli._privacy_screen built the gate without the evidence that has no recipient column, so the
    # refusal of a hosted endpoint said '(no recipient addresses)'; the earlier test found the words in the WARNING.
    root = new_case(tmp_path, [("a.csv", case_rows(), HEADER), ("b.csv", msg_rows(
        [("x@notice-q.example", "Invoice for karin.moreno", ["karin.moreno@harbourline.example"])], start=100),
        NO_EMAIL)])
    exp = export(root, "--no-recipient-column")
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", API_KEY)
    monkeypatch.setattr(llm, "_is_local", lambda url: False)
    sent = []
    monkeypatch.setattr(llm, "_post", lambda *a, **k: sent.append(a))
    capsys.readouterr()
    hosted = ["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
              "https://llm.invalid/v1", "--model", "m"]
    assert main(hosted + ["--no-recipient-column"]) == 3
    err = errors(capsys.readouterr().err)
    assert len(err) == 1 and "(recipient masking is off for evidence 2, so they can hold recipient addresses and " \
                             "names) to llm.invalid. Pass --allow-external" in err[0]
    assert "no recipient addresses" not in err[0]
    # With the recipient column mapped everywhere, the refusal says that the questions hold no recipient addresses.
    root2 = one_case(tmp_path, case_rows(), name="case2")
    exp2 = export(root2)
    capsys.readouterr()
    assert main(["sendgrid", "enrich-run", str(root2), str(exp2), *hosted[4:]]) == 3
    assert "subjects (no recipient addresses) to llm.invalid" in errors(capsys.readouterr().err)[0]
    assert sent == []


def test_with_masking_off_the_transcript_the_audit_log_and_the_import_say_so(tmp_path, capsys, monkeypatch,
                                                                             fake_model):  # noqa: F811
    off = {"recipient_addresses_checked": 0, "evidence_without_recipient_column": [1], "recipient_masking": "off"}
    root = new_case(tmp_path, [("activity.csv", case_rows(), NO_EMAIL)])
    exp = export(root, "--no-recipient-column")
    assert run(root, exp, fake_model, monkeypatch, "--no-recipient-column") in OK
    recs = records(exp)
    assert recs and all(r["recipient_masking"] == "off" and r["evidence_without_recipient_column"] == [1]
                        for r in recs)
    assert audit(root, "sendgrid enrich-run")[-1]["result"]["privacy"] == off
    entry = audit(root, "sendgrid enrich-import")[-1]
    assert entry["result"]["privacy"] == off
    imp = sorted((root / "analysis" / "valkyrie" / "enrichment").glob("import-*"))[-1]
    assert json.loads((imp / "import.json").read_text(encoding="utf-8"))["privacy"] == off
    assert main(["verify", str(root)]) == 0
    # Masking on: the records carry nothing extra, and the audit log and import.json say that it was on.
    root2 = one_case(tmp_path, case_rows(), name="case2")
    exp2 = export(root2)
    assert run(root2, exp2, fake_model, monkeypatch) in OK
    assert all("recipient_masking" not in r for r in records(exp2))
    on = {"recipient_addresses_checked": len(RCPTS), "evidence_without_recipient_column": [],
          "recipient_masking": "on"}
    assert audit(root2, "sendgrid enrich-run")[-1]["result"]["privacy"] == on
    imp2 = sorted((root2 / "analysis" / "valkyrie" / "enrichment").glob("import-*"))[-1]
    assert json.loads((imp2 / "import.json").read_text(encoding="utf-8"))["privacy"] == on


@pytest.mark.parametrize("how", ["interrupted", "failed"])
def test_after_an_interrupted_or_failed_run_the_suggested_import_keeps_the_option(tmp_path, capsys, monkeypatch,
                                                                                  fake_model, how):  # noqa: F811
    # Re-check finding: the NOTE after an interrupted or failed run left out --no-recipient-column, and the command
    # it printed exited 3.
    root = new_case(tmp_path, [("activity.csv", case_rows(), NO_EMAIL)])
    exp = export(root, "--no-recipient-column")
    real, calls = llm._post, []

    def stop_second(*a, **k):
        calls.append(1)
        if len(calls) == 2:
            raise KeyboardInterrupt if how == "interrupted" else RuntimeError("unexpected")
        return real(*a, **k)
    monkeypatch.setattr(llm, "_post", stop_second)
    capsys.readouterr()
    rc = run(root, exp, fake_model, monkeypatch, "--no-recipient-column", "--batch", "1")
    assert rc == (130 if how == "interrupted" else 4)
    err = capsys.readouterr().err
    command = err.split("To import them: ", 1)[1].splitlines()[0]
    argv = shlex.split(command)
    assert argv[:3] == ["valkyrie-ir", "sendgrid", "enrich-import"] and "--no-recipient-column" in argv
    entry = audit(root, "sendgrid enrich-run")[-1]["result"]
    assert entry["failed"] and entry["privacy"]["recipient_masking"] == "off"
    assert all(r["recipient_masking"] == "off" for r in records(exp))
    monkeypatch.setattr(llm, "_post", real)
    assert main(argv[1:]) == 0
    assert store(root, "SELECT count(*) FROM en_subject")[0][0] == 1   # no recipient column: subjects only
    assert main(["verify", str(root)]) == 0
