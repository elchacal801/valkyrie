"""Regression tests for the enrichment findings of the independent check of the merge-point fixes: a recipient address
or name with a control character or a line break inside it in a model reply (the answer check reads the character
as a space, the transcript check did not), and the cost of checking a reply over 256K characters for the transcript.

All inputs are SYNTHETIC: activity CSVs are built inline in the documented Email Activity column order (none is a
capture of real SendGrid output), the addresses use reserved example domains and made-up names, and model replies
come from fake HTTP servers on 127.0.0.1 in this file or are built in the tests, never from a real model.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import enrich, llm, privacy  # noqa: E402
from tests.test_valkyrie_ir_privacy import export, msg_rows, names_of, one_case, read  # noqa: E402

RCPTS = ["karin.moreno@harbourline.example", "tina.turner@northgate.example", "jo@harbourline.example",
         "u1@other-q.example", "u2@other-q.example"]
API_KEY = "sk-test-placeholder"
WITHHELD = {"response": llm.ADDRESS_WITHHELD, "response_masked": 1, "response_withheld": llm.REPLY_WITHHELD}


def gate():
    return names_of(*RCPTS).gate()


def wrap(provider, parts):
    if provider in ("anthropic", "bedrock", "vertex"):
        return {"content": [{"type": "text", "text": p} for p in parts]}
    if provider == "gemini":
        return {"candidates": [{"content": {"role": "model", "parts": [{"text": p} for p in parts]}}]}
    return {"choices": [{"message": {"content": parts[0] if len(parts) == 1 else
                                     [{"type": "text", "text": p} for p in parts]}}]}


def as_answer_reads(rec) -> list[str]:
    """What a transcript record keeps, read as an answer value is read (enrich._clean): its strings, also with the
    model's own JSON escapes decoded, and the model's text with its parts joined."""
    dump = json.dumps(rec, ensure_ascii=False)
    out = [privacy.json_unescape(dump), privacy.json_unescape(privacy.json_unescape(dump))]
    for provider in ("openai-compatible", "anthropic", "gemini"):
        try:
            t = llm._text(provider, rec.get("response"))
        except (ValueError, AttributeError):
            continue
        out += [t, privacy.json_unescape(t)]
    return [enrich._clean(v) for v in out]


def answers(**vals):
    a = {"key": "harbourline.example", "organisation": "O", "description": "d", "sector": "other",
         "hq_country": "", "confidence": "low", "notes": ""}
    a.update(vals)
    return a


# ----- 1: a control character or a line break inside a recipient name or address -----------------------------------

CONTROLS = ["\x00", "\x01", "\x08", "\x1b", "\x1f", "\x7f", "\x85", "\x9f"]
VALUES = ["Karin{c}Moreno", "CFO Karin{c} Moreno", "Tina{c}Turner wrote", "tina{c}turner",
          "contact karin{c}.moreno at harbourline.example", "karin.moreno{c}@harbourline.example",
          "tina.turner at north{c}gate.example"]


def check_kept(g, v: str, text_parts: list[str], provider="openai-compatible"):
    """The transcript record of a reply whose text parts are ``text_parts`` and hold ``v``: withheld, or masked with
    nothing left to mask when read as an answer value is read; withheld whenever the gate's own reading of the text
    (as written and decoded, Gate.clean_reply) leaves it as it is, so that it cannot be masked where it is written."""
    rec = llm._transcript_response(wrap(provider, text_parts), g, provider)
    joined = "".join(text_parts)
    if g.clean_reply(joined) == (joined, False):
        assert rec == WITHHELD, (v, text_parts)
    else:
        assert rec == WITHHELD or rec.get("response_masked"), (v, text_parts)
    for seen in as_answer_reads(rec):
        assert g.clean(seen) == (seen, False), (v, seen)
    return rec


@pytest.mark.parametrize("ch", CONTROLS)
@pytest.mark.parametrize("value", VALUES)
def test_a_control_character_inside_a_recipient_name_or_address_does_not_stay_in_the_transcript(ch, value):
    # Re-check finding: 'contact karin<DEL>.moreno at harbourline.example' was refused by the answer check (which reads
    # the DEL as a space) and 'CFO Karin<DEL>Moreno' stored as 'CFO <rcpt-name>', but the transcript kept both
    # replies as written: the gate reads the DEL as part of a word.
    g = gate()
    v = value.format(c=ch)
    stored, refused = g.answer(enrich._clean(v))
    assert refused or stored != enrich._clean(v), v   # the answer check refuses or masks the value
    for where in ("value", "prose"):
        for ascii_only in (True, False):   # the character written as a JSON escape (\u007f) or as it is
            text = json.dumps({"answers": [answers(notes=v if where == "value" else "x")]},
                              ensure_ascii=ascii_only)
            if where == "prose":
                text = f"Note: {v}. " + text
            for parts in ([text], [text[:len(text) // 2], text[len(text) // 2:]]):
                check_kept(g, v, parts)


def test_the_cases_of_the_re_check_are_withheld():
    g = gate()
    for v in ("contact karin\x7f.moreno at harbourline.example", "CFO Karin\x7fMoreno", "Seen by Tina\x1fTurner",
              "Karin\x00Moreno", "Karin\x01 Moreno"):
        for text in (json.dumps({"answers": [answers(notes=v)]}), json.dumps({"answers": [answers(notes=v)]},
                                                                           ensure_ascii=False), f"Note: {v}."):
            assert llm._transcript_response(wrap("openai-compatible", [text]), g, "openai-compatible") == WITHHELD


@pytest.mark.parametrize("value", ["contact karin\n.moreno at harbourline.example",
                                   "karin.moreno\n@harbourline.example", "write to karin.moreno at\nharbourline.example",
                                   "Tina\u2028Turner", "jo\u2029@harbourline.example", "jo\n@\nharbourline.example"])
@pytest.mark.parametrize("provider", ["anthropic", "gemini", "openai"])
def test_a_line_break_inside_a_recipient_address_does_not_stay_in_the_transcript(provider, value):
    # The answer check reads a line break as a space, so 'karin\n.moreno at harbourline.example' is a recipient
    # address to it; the gate does not read an address across lines.
    g = gate()
    stored, refused = g.answer(enrich._clean(value))
    assert refused or stored != enrich._clean(value)
    for text in (json.dumps({"answers": [answers(notes=value)]}), f"I could not answer. {value}"):
        check_kept(g, value, [text], provider)
    assert llm._transcript_response(wrap(provider, ["contact karin\n.moreno at harbourline.example"]), g,
                                    provider) == WITHHELD


def test_a_control_character_split_across_text_parts_does_not_stay_in_the_transcript():
    g = gate()
    for parts in (["Signed Karin", "\x7fMoreno"], ["Signed Karin\x01", "Moreno"],
                  ['{"answers": [{"notes": "Seen by Tina\\u001f', 'Turner"}]}'],
                  ["contact karin\x7f.mor", "eno at harbourline.example"]):
        for provider in ("anthropic", "gemini", "openai-compatible"):
            assert llm._transcript_response(wrap(provider, parts), g, provider) == WITHHELD, (parts, provider)


def test_control_characters_and_line_breaks_that_hide_nothing_keep_the_reply():
    # The counterpart: a name masked where it is written stays masked and the reply is kept, also around control
    # characters and in a reply written over several lines; nothing is withheld without reason.
    g = gate()
    text = json.dumps({"answers": [answers(description="CFO Karin Moreno\x7f", notes="Seen by Tina Turner")]},
                      indent=1, ensure_ascii=False)
    text = "Note:\nseen by Karin Moreno.\n" + text
    rec = llm._transcript_response(wrap("openai-compatible", [text]), g, "openai-compatible")
    assert "response_withheld" not in rec and rec["response_masked"] == 1
    content = rec["response"]["choices"][0]["message"]["content"]
    assert content.startswith("Note:\nseen by <rcpt-name>.\n{\n")
    kept = json.loads(content.split("\n", 2)[2])["answers"][0]
    assert kept["description"] == "CFO <rcpt-name>\x7f" and kept["notes"] == "Seen by <rcpt-name>"
    clean = json.dumps({"answers": [answers(description="Regional\x01bank", notes="line one\nline two")]}, indent=2)
    rec = llm._transcript_response(wrap("anthropic", [clean[:40], clean[40:]]), g, "anthropic")
    assert rec == {"response": wrap("anthropic", [clean[:40], clean[40:]])}


class ControlModel(BaseHTTPRequestHandler):
    """An OpenAI-compatible endpoint on 127.0.0.1 that answers every domain row with control characters inside
    recipient names and addresses, as ``mode`` says: 'address' (a recipient address in the notes, which the answer
    check refuses) or 'names' (names in the description and the notes, which the answer check masks)."""
    mode = "names"
    seen: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        ControlModel.seen.append(body)
        rows = json.loads(body["messages"][1]["content"].split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
        if ControlModel.mode == "address":
            vals = {"notes": "contact karin\x7f.moreno at harbourline.example"}
        else:
            vals = {"description": "CFO Karin\x7fMoreno", "notes": "Seen by Tina\x1fTurner"}
        out = [answers(key=r["key"], **vals) for r in rows]
        data = json.dumps({"choices": [{"message": {"content": json.dumps({"answers": out})}}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def control_model():
    ControlModel.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), ControlModel)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.mark.parametrize("mode", ["address", "names"])
def test_enrich_run_keeps_no_name_or_address_the_answer_check_refuses_or_masks(tmp_path, monkeypatch, control_model,
                                                                             mode):
    ControlModel.mode = mode
    rows = msg_rows([("billing@notice-q.example", "Invoice overdue", RCPTS),
                     ("it@helpdesk-q.example", "Your mailbox is full", RCPTS[:3])])
    root = one_case(tmp_path, rows)
    exp = export(root)
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", API_KEY)
    monkeypatch.setattr(llm, "_sleep", lambda s: None)
    rc = main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
               control_model + "/v1", "--model", "m", "--only", "domains"])
    assert rc == (1 if mode == "address" else 0)
    recs = [json.loads(x) for x in sorted(exp.glob("llm-*/transcript.jsonl"))[-1].read_text(encoding="utf-8")
            .splitlines()]
    assert recs and len(recs) == len(ControlModel.seen) == (2 if mode == "address" else 1)   # one retry
    g = names_of(*RCPTS).gate()
    for r in recs:
        assert r["response"] == llm.ADDRESS_WITHHELD and r["response_withheld"] == llm.REPLY_WITHHELD
        for seen in as_answer_reads(r):
            assert g.clean(seen) == (seen, False)
            assert "moreno" not in privacy.normalise(seen) and "turner" not in privacy.normalise(seen)
    if mode == "names":   # the answers themselves are masked as before
        filled = read(next((exp / "filled").glob("domains-*.csv")))
        assert filled and {(r["description"], r["notes"]) for r in filled} == {("CFO <rcpt-name>",
                                                                                "Seen by <rcpt-name>")}
    assert main(["verify", str(root)]) == 0


# ----- 2: a reply over 256K characters is checked in linear time ------------------------------------------------------

def long_reply(n_answers: int, parts: int, provider="openai-compatible"):
    """A reply whose keys are recipient organisation domains (each a span the gate skips) and whose descriptions hold
    recipient names, cut into ``parts`` text parts."""
    out = [answers(key=f"org{i % 20}-q.example", description="Seen by Karin Moreno and Tina Turner at the office",
                   notes="Tina Turner") for i in range(n_answers)]
    text = json.dumps({"answers": out})
    step = len(text) // parts + 1
    return wrap(provider, [text[i:i + step] for i in range(0, len(text), step)]), text


@pytest.mark.parametrize("parts", [1, 4])
def test_only_the_part_a_long_reply_start_comes_from_is_cleaned(monkeypatch, parts):
    # Re-check finding: every string of a reply over 256K characters was cleaned whole (and its joined text twice
    # more), which with many skipped domains and names in one text took minutes for a reply near the 4 MB limit.
    g = names_of(*RCPTS, *(f"x{i}@org{i}-q.example" for i in range(20))).gate()
    resp, text = long_reply(12000, parts)
    assert len(text) > 8 * llm.TRANSCRIPT_REPLY_CHARS
    read_chars = [0]
    real = g.clean_reply

    def counted(s):
        read_chars[0] += len(s)
        return real(s)
    monkeypatch.setattr(g, "clean_reply", counted)
    rec = llm._transcript_response(resp, g, "openai-compatible")
    # The part the start comes from (twice the start's length), with the parts joined and the start once more.
    assert read_chars[0] <= 8 * (llm.TRANSCRIPT_REPLY_CHARS // 4) < len(text) // 4, read_chars[0]
    assert rec["response_truncated"] and rec["response_chars"] == len(json.dumps(resp, ensure_ascii=False))
    assert len(rec["response_start"]) == llm.TRANSCRIPT_REPLY_CHARS // 4 and rec["response_masked"] >= 1
    start = privacy.normalise(privacy.json_unescape(rec["response_start"]))
    assert "karin" not in start and "turner" not in start and "<rcpt-name>" in start


def test_a_long_reply_is_withheld_for_what_its_start_would_show_and_kept_otherwise():
    g = gate()
    pad = "y" * (llm.TRANSCRIPT_REPLY_CHARS + 1)
    # A name split across parts, or written with a control character or a line break inside, in the start: withheld.
    for parts in (["Note: Karin Mo", "reno asked. " + pad], ["Note: Karin\x7fMoreno asked. " + pad],
                  ["Note: write to karin\x7f.moreno at harbourline.example. " + pad],
                  ['{"answers": [{"notes": "Seen by Tina\\u001fTurner"}]} ' + pad]):
        assert llm._transcript_response(wrap("anthropic", parts), g, "anthropic") == WITHHELD, parts[0][:40]
    # The same far past the start is not kept, so it does not withhold the reply; the start is kept as it came.
    for tail in (["Karin Mo", "reno"], ["Karin\x7fMoreno"], ["write to karin\x7f.moreno at harbourline.example"]):
        rec = llm._transcript_response(wrap("anthropic", ["Note: nothing to add. " + pad, *tail]), g, "anthropic")
        assert rec["response_truncated"] and "response_withheld" not in rec and "response_masked" not in rec
        assert rec["response_start"] == json.dumps(wrap("anthropic", ["Note: nothing to add. " + pad]))[
            :llm.TRANSCRIPT_REPLY_CHARS // 4]
        assert rec["response_sha256"] == llm.hashlib.sha256(json.dumps(
            wrap("anthropic", ["Note: nothing to add. " + pad, *tail]), ensure_ascii=False).encode()).hexdigest()


def test_the_cut_part_of_a_long_reply_starts_as_the_reply_does():
    # llm._head: the JSON text of what is cleaned starts as the JSON text of the reply, for at least the budget.
    resp = {"id": "r1", "choices": [{"index": 0, "message": {"role": "assistant", "content": [
        {"type": "text", "text": "a\n\"b\" " * 30_000}, {"type": "text", "text": "c" * 10}]}}], "usage": {"n": 1}}
    full = json.dumps(resp, ensure_ascii=False)
    for budget in (10, 100, 5_000, 150_000, len(full) + 10):
        cut = llm._head(resp, [budget])
        dump = json.dumps(cut, ensure_ascii=False)
        same = len(dump) if budget >= len(full) else min(budget, len(dump))
        assert dump[:same - 4] == full[:same - 4], budget
        if budget >= len(full):
            assert cut == resp
        else:
            assert len(dump) >= budget - 4 or dump == full
    assert llm._head("x" * 100, [10]) == "x" * 10
