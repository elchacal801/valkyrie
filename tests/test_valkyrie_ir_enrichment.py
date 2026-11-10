"""Regression tests for the enrichment workflow (enrich-export, enrich-run, enrich-import), the restricted recipient
export and verify.

All inputs are SYNTHETIC: activity CSVs are built inline in the documented Email Activity column order (none is a
capture of real SendGrid output), and model answers come from fake HTTP servers on 127.0.0.1 in this file, never
from a real model or a remote host. API keys are made-up strings.
"""

import base64
import csv
import json
import os
import shlex
import stat
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir import cli  # noqa: E402
from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import llm  # noqa: E402

HEADER = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "credential_id", "subject", "from",
          "email", "asm_group_id", "template_id", "originating_ip", "reason", "outbound_ip", "outbound_ip_type", "mx",
          "attempt", "url"]
T0 = 1759795200  # 2025-10-07T00:00:00Z
OK = (0, 1)
D_HEAD = ["key", "organization", "description", "sector", "hq_country", "confidence", "notes"]
S_HEAD = ["key", "language", "translation_en", "intent", "impersonated_brand", "theme", "confidence", "notes"]
# (address, first name) of the SYNTHETIC recipients; the example.* and .test domains are reserved names.
PEOPLE = [("john.smith@acme-corp.example", "John"), ("jane.doe@beta-industries.example", "Jane"),
          ("carl.berg@uni-test.example", "Carl"), ("dora.lind@agency-one.example", "Dora"),
          ("erik.holm@gamma-works.example", "Erik"), ("fran.kole@delta-labs.example", "Fran")]
SPOOFED = "jane.doe@beta-industries.example"   # a recipient whose address is also used as a From address
FORMULA = "=cmd|' /C calc'!A0+HYPERLINK(A1)"
# How a fake server re-encodes the API key it was sent: the pieces it writes into successive answers.
REENCODE = {
    "percent": lambda k: [urllib.parse.quote(k, safe="")],
    "split": lambda k: [k[:14], k[14:]],
    "newline": lambda k: [k[:10] + "\n" + k[10:]],
    "hyphen": lambda k: [k[:10] + "-" + k[10:]],
    "base64": lambda k: [base64.b64encode(f"echo {k}".encode()).decode()],
    "reversed": lambda k: [k[::-1]],
    "zero-width": lambda k: ["\u200b".join(k)],
    "pieces": lambda k: [k[i:i + 6] for i in range(0, len(k), 6)],
}


def ev(ts, n, event, email, subject, sender):
    """One SYNTHETIC activity row."""
    return [str(ts), f"r{n:05d}.f{n:06d}.0", event, "", f"r{n:05d}", "", subject, sender, email, "", "",
            "203.0.113.9" if event == "processed" else "", "", "", "", "", "", ""]


def rows():
    out, n = [], 0
    for email, first in PEOPLE:
        lp, dom = email.split("@")
        for sender, subject in [
            ("rechnung@zahlung.example", f"Ihre Rechnung Nr. {1000 + n} ist bereit"),
            ("it@helpdesk.example", f"{first}, your mailbox {lp} on {dom} is full"),
            # the From of this campaign is another recipient's address, in three spellings
            ("Jane Doe <JANE.DOE%40beta-industries.example>", "Shared document"),
            ("jane.doe＠beta-industries.example", "Shared document"),
        ]:
            out.append(ev(T0 + n * 10, n, "processed", email, subject, sender))
            out.append(ev(T0 + n * 10 + 5, n, "delivered", email, subject, sender))
            n += 1
    out.append(ev(T0 + n * 10, n, "processed", "kim.ries@acme-corp.example", "Shared document", SPOOFED))
    return out


def write_csv(path: Path, data, header=HEADER):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(data)
    return path


def new_case(tmp_path, name="case") -> Path:
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    src = write_csv(root / "evidence" / "activity.csv", rows())
    assert main(["intake", str(root), str(src), "--source", "sendgrid-activity-csv", "--filter", "key test"]) in OK
    return root


def export(root) -> Path:
    assert main(["sendgrid", "enrich-export", str(root)]) == 0
    return sorted((root / "analysis" / "valkyrie" / "enrichment").glob("export-*"))[-1]


def read(path: Path) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def write(path: Path, header, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(data)


def fill(exp: Path, org="Skill Org", name="01"):
    write(exp / "filled" / f"domains-{name}.csv", D_HEAD,
          [[r["key"], f"{org} {i}", "d", "government", "", "low", ""] for i, r in enumerate(read(exp /
                                                                                                  "domains.csv"))])
    write(exp / "filled" / f"subjects-{name}.csv", S_HEAD,
          [[r["key"], "German", "t", "unknown", "", "x", "low", ""] for r in read(exp / "subjects.csv")])


def audit_entries(root) -> list[dict]:
    return [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text(encoding="utf-8").splitlines()]


def case_files_text(root) -> str:
    return "\n".join(p.read_bytes().decode("utf-8", "replace") for p in root.rglob("*")
                     if p.is_file() and p.suffix in (".csv", ".jsonl", ".json", ".md", ".txt"))


def store_rows(root, sql):
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        return con.execute(sql).fetchall()
    except duckdb.CatalogException:
        return None
    finally:
        con.close()


# ----- fake model server --------------------------------------------------------------------------------------------

class Fake(BaseHTTPRequestHandler):
    """Answers like an OpenAI-compatible chat API. ``mode`` changes the reply; every request is recorded, and every
    reply body sent is kept in ``replies``."""
    mode = "ok"
    seen: list = []
    replies: list = []
    extra = ""
    lock = threading.Lock()

    def log_message(self, *a):
        pass

    def do_GET(self):
        Fake.seen.append({"method": "GET", "path": self.path, "headers": dict(self.headers), "body": ""})
        self.send_response(200)
        self.end_headers()

    def _send(self, status, data: bytes, length=True):
        self.send_response(status)
        self.send_header("content-type", "application/json")
        if length:
            self.send_header("content-length", str(len(data)))
        self.end_headers()
        Fake.replies.append(data)
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length", 0))).decode()
        with Fake.lock:
            Fake.seen.append({"method": "POST", "path": self.path, "headers": dict(self.headers), "body": raw})
            n = len(Fake.seen)
        mode = Fake.mode
        if mode == "redirect":
            self.send_response(302)
            self.send_header("location", Fake.extra)
            self.end_headers()
            return
        if mode == "hang" and n > 2:
            time.sleep(4)
            return
        if mode == "status500":
            return self._send(500, b"{}")
        if mode == "401":
            return self._send(401, b'{"error": "bad key"}')
        body = json.loads(raw)
        user = body["messages"][-1]["content"]
        qrows = json.loads(user.split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
        key = self.headers.get("authorization", "")[len("Bearer "):]
        ans = []
        for r in qrows:
            if "template" in r:
                ans.append({"key": r["key"], "language": "German", "translation_en": "t", "intent": "unknown",
                            "impersonated_brand": "", "theme": "x", "confidence": "low",
                            "notes": f"echo {key}" if mode == "echo" else ""})
            else:
                ans.append({"key": r["key"], "organization": "Model Org", "description": "d",
                            "sector": "spaceships" if mode == "bad" else "technology", "hq_country": "",
                            "confidence": "low", "notes": f"echo {key}" if mode == "echo" else ""})
        if mode == "formula":   # text a spreadsheet would run as a formula (the model repeats attacker text)
            for a in ans:
                if "translation_en" in a:
                    a["translation_en"] = FORMULA
                else:
                    a["description"], a["notes"] = "+SUM(1+1)", "ok; =1+2"
        if mode == "badvocab":   # recipient names in a vocabulary value, and a recipient address as a key
            subj = [a for a in ans if "intent" in a]
            if subj:
                subj[0]["intent"] = "Jane Doe john.smith carl berg"
            ans.append({"key": "jane.doe at beta-industries.example", "organization": "x", "sector": "other",
                        "confidence": "low"})
        if mode == "reencode":   # the key in another form, in the notes of successive answers (Fake.extra: the form)
            for a, piece in zip(ans, REENCODE[Fake.extra](key)):
                a["notes"] = piece
        text = json.dumps({"answers": ans})
        if mode == "escaped":   # a recipient address and name in the answers' JSON, written with \\u escapes
            text = json.dumps({"answers": [dict(a, notes="reply to john.smith@acme-corp.example, signed Jane Doe")
                                           for a in ans]})
            text = text.replace("@", "\\u0040").replace("Jane", "\\u004aane")
        if mode in ("echo-unicode", "echo-split"):   # the key in every answer, hidden from a check of the raw reply
            note = json.dumps(f"echo {key}")[1:-1]
            text = text.replace('"notes": ""', f'"notes": "{note}"')
        if mode == "surrogate":   # a lone surrogate (\\ud800) in an answer value, as JSON allows
            text = text.replace('"description": "d"', '"description": "d\\ud800x"')
        if mode == "echo-unicode":   # its first character and every '/' as \\u escapes in the answers' JSON
            text = text.replace(key, "\\u%04x" % ord(key[0]) + key[1:].replace("/", "\\u002f"))
        if mode == "parts":
            out = {"choices": [{"message": {"content": [{"type": "text", "text": text[:20]},
                                                        {"type": "text", "text": text[20:]}]}}]}
        elif mode == "echo-split":   # the answers' JSON in text parts, cut in the middle of every key
            half, pieces = len(key) // 2, text.split(key)
            parts = ([pieces[0] + key[:half]] + [key[half:] + p + key[:half] for p in pieces[1:-1]]
                     + [key[half:] + pieces[-1]])
            out = {"choices": [{"message": {"content": [{"type": "text", "text": t} for t in parts]}}]}
        elif mode in ("choice-str", "content-obj", "list", "deep", "null"):
            out = {"choice-str": {"choices": ["x"]},
                   "content-obj": {"choices": [{"message": {"content": {"a": 1}}}]},
                   "list": [1, 2, 3],
                   "null": {"choices": [{"message": {"content": None}}]},
                   "deep": None}[mode]
            if mode == "deep":
                return self._send(200, b"[" * 200000 + b"]" * 200000)
        else:
            out = {"choices": [{"message": {"content": text}}]}
        if mode == "echo":
            out["error_detail"] = f"key used: {key}"
        if mode in ("huge", "huge-nolength"):
            out["pad"] = "A" * 60000
        self._send(200, json.dumps(out).encode(), length=mode != "huge-nolength")


@pytest.fixture
def fake():
    Fake.mode, Fake.seen, Fake.replies, Fake.extra = "ok", [], [], ""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture(autouse=True)
def _no_keys_and_no_waiting(monkeypatch):
    for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "VALKYRIE_LLM_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(llm, "_sleep", lambda s: None)


def run_model(root, exp, base, *more):
    return main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                 base + "/v1", "--model", "fake", *more])


# ----- B#0: the API key never reaches the case or the terminal --------------------------------------------------------

@pytest.mark.parametrize("provider,env,extra", [
    ("anthropic", "ANTHROPIC_API_KEY", []),
    ("openai-compatible", "VALKYRIE_LLM_API_KEY", ["--model", "fake"]),
])
@pytest.mark.parametrize("bad", ["\r", "\n", "\t", " ", "\x7f", "é"])
def test_api_key_with_control_or_odd_characters_is_refused_unshown(tmp_path, fake, monkeypatch, capsys, provider,
                                                                     env, extra, bad):
    key = "sk-FAKE-not-a-real-key-0123456789"
    monkeypatch.setenv(env, key + bad)
    root = new_case(tmp_path)
    exp = export(root)
    capsys.readouterr()
    rc = main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", provider, "--base-url",
               fake + ("/v1" if provider != "anthropic" else ""), "--only", "domains", *extra])
    out = capsys.readouterr()
    assert rc == 3
    assert env in out.err and "not shown" in out.err
    assert key not in out.out + out.err
    assert key not in case_files_text(root)
    assert not Fake.seen and not list(exp.glob("llm-*"))


def test_api_key_is_scrubbed_from_replies_and_exception_text(tmp_path, fake, monkeypatch, capsys):
    key = "sk-FAKE-echoed-back-0123456789"
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", key)
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = "echo"   # the server puts the key in every answer and in an extra reply field
    capsys.readouterr()
    assert run_model(root, exp, fake) == 1
    assert Fake.seen and Fake.seen[0]["headers"]["Authorization"] == f"Bearer {key}"
    assert key not in case_files_text(root)
    # A reply holding the key is neither used nor kept: the request counts as failed and nothing is imported.
    assert "contains the API key" in capsys.readouterr().err
    assert not store_rows(root, "SELECT * FROM en_domain")
    tr = [json.loads(x) for x in next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8").splitlines()]
    assert tr and all("contains the API key" in r["error"] and "response" not in r for r in tr)
    # An exception whose text holds the key (for example from the HTTP library) is scrubbed before it is shown,
    # recorded or kept in the transcript.

    def boom(*a, **k):
        raise ValueError(f"Invalid header value b'Bearer {key}'")
    monkeypatch.setattr(llm, "_post", boom)
    capsys.readouterr()
    assert run_model(root, exp, fake, "--only", "domains") == 3
    out = capsys.readouterr()
    assert key not in out.out + out.err and "<api key>" in out.err
    assert key not in case_files_text(root)
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("provider,env", [("openai-compatible", "VALKYRIE_LLM_API_KEY"), ("openai", "OPENAI_API_KEY")])
@pytest.mark.parametrize("mode", ["echo-unicode", "echo-split"])
def test_a_key_hidden_in_the_models_text_is_refused(tmp_path, fake, monkeypatch, capsys, mode, provider, env):
    """The answers hold the API key only once the reply's text parts are joined (echo-split), or once the answers'
    JSON in that text is decoded (echo-unicode, with its '/' written as \\u002f): the raw reply and its decoded JSON
    never hold it. The reply is refused, and the key reaches neither the answer files, the store, the transcript nor
    the report."""
    key = "sk-FAKE-probe/0123456789abcdefXYZ"   # made up; the '/' is written as \\u002f in echo-unicode
    monkeypatch.setenv(env, key)
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = mode
    capsys.readouterr()
    assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", provider, "--base-url", fake + "/v1",
                 "--model", "fake"]) == 1
    assert all(r["path"] == "/v1/chat/completions" for r in Fake.seen)
    err = capsys.readouterr().err
    assert Fake.replies and len(Fake.replies) == len(Fake.seen)
    for raw in Fake.replies:
        text = raw.decode()
        for hay in (text, json.dumps(json.loads(text), ensure_ascii=False)):
            assert key not in hay and key not in hay.replace("\\", "")
    assert "contains the API key, so it was neither used nor kept" in err
    assert not list(exp.glob("filled/*.csv"))
    assert not store_rows(root, "SELECT * FROM en_domain") and not store_rows(root, "SELECT * FROM en_subject")
    tr = [json.loads(x) for x in next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8").splitlines()]
    assert tr and all("contains the API key" in r["error"] and "response" not in r for r in tr)
    assert main(["sendgrid", "report", str(root)]) in OK
    out = capsys.readouterr()
    assert list(root.glob("reports/sendgrid-triage-*.json"))
    assert key not in out.out + out.err + err
    assert key not in case_files_text(root)
    assert main(["verify", str(root)]) == 0


# ----- B#1: redirects are never followed ------------------------------------------------------------------------------

def test_redirects_are_refused_and_name_the_target(tmp_path, fake, monkeypatch, capsys):
    hits = []

    class Target(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            hits.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()
        do_POST = do_GET
    tsrv = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=tsrv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("VALKYRIE_LLM_API_KEY", "sk-FAKE-REDIRECT-TEST")
        root = new_case(tmp_path)
        exp = export(root)
        Fake.mode, Fake.extra = "redirect", f"http://127.0.0.1:{tsrv.server_address[1]}/collect"
        capsys.readouterr()
        assert run_model(root, exp, fake) == 1
    finally:
        tsrv.shutdown()
    err = capsys.readouterr().err
    assert not hits, "the redirect was followed"
    assert len(Fake.seen) == 1   # the run stops at the first redirect
    assert "redirect" in err and f"127.0.0.1:{tsrv.server_address[1]}" in err and "not followed" in err
    transcript = next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8")
    rec = json.loads(transcript.splitlines()[0])
    assert rec["status"] is None and "redirect" in rec["error"] and rec["url"].startswith(fake)
    assert store_rows(root, "SELECT count(*) FROM en_import") is None   # nothing was imported


# ----- B#2: any reply shape is handled without a crash ----------------------------------------------------------------

def test_content_as_a_list_of_parts_is_read(tmp_path, fake):
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = "parts"
    assert run_model(root, exp, fake) == 0
    assert store_rows(root, "SELECT count(*) FROM en_domain")[0][0] == len(read(exp / "domains.csv"))


@pytest.mark.parametrize("mode", ["choice-str", "content-obj", "list", "deep", "null"])
def test_odd_reply_shapes_are_recorded_as_errors(tmp_path, fake, capsys, mode):
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = mode
    capsys.readouterr()
    assert run_model(root, exp, fake, "--only", "domains") == 1
    err = capsys.readouterr().err
    assert "WARNING" in err and "unexpected" not in err and "Traceback" not in err
    transcript = next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8").splitlines()
    assert len(transcript) == len(Fake.seen) == 2   # one batch, asked twice (the second time with the problem)
    assert main(["verify", str(root)]) == 0


# ----- B#3: no symbolic link is followed below analysis/valkyrie ------------------------------------------------------

def test_symlinked_output_folders_are_refused(tmp_path, fake, monkeypatch, capsys):
    root = new_case(tmp_path)
    reports = root / "reports"
    mode = stat.S_IMODE(os.stat(reports).st_mode)
    os.symlink("../../reports", root / "analysis" / "valkyrie" / "restricted")
    capsys.readouterr()
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 3
    assert "symbolic link" in capsys.readouterr().err
    assert stat.S_IMODE(os.stat(reports).st_mode) == mode and not list(reports.iterdir())
    os.unlink(root / "analysis" / "valkyrie" / "restricted")
    # A symlink below restricted/ (as if planted where the next folder would be created) is not followed either.
    (root / "analysis" / "valkyrie" / "restricted").mkdir(mode=0o700)
    os.symlink(str(reports), root / "analysis" / "valkyrie" / "restricted" / "recipients-20990101T000000Z")
    monkeypatch.setattr(cli, "_stamp", lambda: "20990101T000000Z")
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    assert not list(reports.iterdir())
    made = root / "analysis" / "valkyrie" / "restricted" / "recipients-20990101T000000Z_02"
    assert (made / "recipients.csv").is_file()
    # enrichment/, an export's filled/ and the export folder itself
    other = tmp_path / "elsewhere"
    other.mkdir()
    os.symlink(str(other), root / "analysis" / "valkyrie" / "enrichment")
    assert main(["sendgrid", "enrich-export", str(root)]) == 3
    assert not list(other.iterdir())
    os.unlink(root / "analysis" / "valkyrie" / "enrichment")
    exp = export(root)
    (exp / "filled").rmdir()
    os.symlink(str(other), exp / "filled")
    capsys.readouterr()
    assert run_model(root, exp, fake) == 3
    assert "symbolic link" in capsys.readouterr().err and not Fake.seen and not list(other.iterdir())
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "t"]) == 3


# ----- B#4: reply size cap -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", ["huge", "huge-nolength"])
def test_oversized_replies_are_refused_and_the_transcript_stays_small(tmp_path, fake, monkeypatch, capsys, mode):
    monkeypatch.setattr(llm, "MAX_REPLY_BYTES", 50_000)
    monkeypatch.setattr(llm, "TRANSCRIPT_REPLY_CHARS", 1_000)
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = mode
    capsys.readouterr()
    assert run_model(root, exp, fake, "--only", "domains", "--no-import") == 1
    err = capsys.readouterr().err
    assert "50,000-byte limit" in err
    t = next(exp.glob("llm-*/transcript.jsonl"))
    assert t.stat().st_size < 60_000
    recs = [json.loads(x) for x in t.read_text(encoding="utf-8").splitlines()]
    assert recs and all("limit" in r["error"] for r in recs)
    assert len(recs) == len(Fake.seen)   # not retried: the reply is refused, not lost


def test_long_replies_are_kept_shortened_in_the_transcript(tmp_path, fake, monkeypatch):
    monkeypatch.setattr(llm, "TRANSCRIPT_REPLY_CHARS", 1_000)
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = "huge"   # 60 kB: under the reply limit, over the transcript limit
    assert run_model(root, exp, fake, "--only", "domains") == 0
    rec = json.loads(next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8").splitlines()[0])
    assert rec["response_truncated"] and rec["response_chars"] > 60_000 and len(rec["response_sha256"]) == 64
    assert len(rec["response_start"]) == 250


# ----- B#5: answers survive a failed request --------------------------------------------------------------------------

def test_a_timeout_keeps_the_answers_already_received(tmp_path, fake, capsys):
    root = new_case(tmp_path)
    exp = export(root)
    n_dom = len(read(exp / "domains.csv"))
    n_sub = len(read(exp / "subjects.csv"))
    assert n_dom == 6 and n_sub >= 1
    Fake.mode = "hang"   # answers two requests, then never replies in time
    capsys.readouterr()
    assert run_model(root, exp, fake, "--batch", "1", "--timeout", "0.5") == 1
    err = capsys.readouterr().err
    assert "no complete reply within 0.5 seconds" in err and "3 batches in a row failed" in err
    assert f"rows not sent because the run stopped: domains 1, subjects {n_sub}" in err
    filled = list((exp / "filled").glob("domains-openai-compatible-*.csv"))
    assert len(filled) == 1 and len(read(filled[0])) == 2
    t = next(exp.glob("llm-*/transcript.jsonl"))
    recs = [json.loads(x) for x in t.read_text(encoding="utf-8").splitlines()]
    # every request is in the transcript, also the ones that timed out (each retried NETWORK_TRIES times)
    assert len(recs) == len(Fake.seen) == 2 + 3 * llm.NETWORK_TRIES
    assert [r["try"] for r in recs if r.get("error")] == [1, 2, 3] * 3
    run_entry = [e for e in audit_entries(root) if e["command"] == "sendgrid enrich-run"][-1]
    assert run_entry["result"]["errors"] and run_entry["result"]["answered"]["domains"] == 2
    assert store_rows(root, "SELECT count(*) FROM en_domain")[0][0] == 2
    assert main(["verify", str(root)]) == 0


def test_an_interrupted_run_keeps_and_records_its_answers(tmp_path, fake, monkeypatch, capsys):
    root = new_case(tmp_path)
    exp = export(root)
    real, calls = llm._post, []

    def interrupt_third(*a, **k):
        calls.append(1)
        if len(calls) == 3:
            raise KeyboardInterrupt
        return real(*a, **k)
    monkeypatch.setattr(llm, "_post", interrupt_third)
    capsys.readouterr()
    assert run_model(root, exp, fake, "--batch", "3", "--enriched-by", "J. Analyst") == 130
    err = capsys.readouterr().err
    filled = list((exp / "filled").glob("domains-openai-compatible-*.csv"))
    assert len(filled) == 1 and len(read(filled[0])) == 6
    entry = audit_entries(root)[-1]
    assert entry["command"] == "sendgrid enrich-run" and entry["result"]["failed"] == "interrupted"
    assert {Path(o["path"]).name for o in entry["outputs"]} == {filled[0].name, "transcript.jsonl"}
    recs = [json.loads(x) for x in next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8")
            .splitlines()]
    assert len(recs) == 3 and recs[-1]["error"] == "interrupted"
    # Final review, problem 3: the answers are recorded but not imported, and the command says how to import them.
    assert store_rows(root, "SELECT count(*) FROM en_domain") is None
    assert "the run was interrupted" in err and "these answers were not imported" in err
    command = err.split("To import them: ", 1)[1].splitlines()[0]
    argv = shlex.split(command)
    assert argv[:3] == ["valkyrie-ir", "sendgrid", "enrich-import"]
    assert argv[argv.index("--files") + 1] == filled[0].name
    assert "(interrupted); J. Analyst" in argv[-1]
    assert main(["verify", str(root)]) == 0
    # The answers are imported with the command printed.
    monkeypatch.setattr(llm, "_post", real)
    assert main(argv[1:]) == 0
    assert store_rows(root, "SELECT count(*) FROM en_domain")[0][0] == 6
    assert store_rows(root, "SELECT enriched_by FROM en_import")[0][0].endswith("(interrupted); J. Analyst")
    assert main(["verify", str(root)]) == 0


def test_a_refused_key_stops_the_run_without_losing_answers(tmp_path, fake, capsys):
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = "401"
    capsys.readouterr()
    assert run_model(root, exp, fake) == 1
    err = capsys.readouterr().err
    assert "refused the API key (HTTP 401)" in err and "rows not sent" in err
    assert len(Fake.seen) == 1


def test_status_500_is_retried_then_recorded(tmp_path, fake, capsys):
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = "status500"
    capsys.readouterr()
    assert run_model(root, exp, fake, "--only", "domains") == 1
    assert "HTTP 500" in capsys.readouterr().err
    assert len(Fake.seen) == llm.STATUS_TRIES   # one batch (25 rows), five tries
    assert store_rows(root, "SELECT count(*) FROM en_import") is None


# ----- B#6: the export is checked before anything is sent -------------------------------------------------------------

def test_edited_questions_are_refused_before_any_request(tmp_path, fake, capsys):
    root = new_case(tmp_path)
    exp = export(root)
    n_entries = len(audit_entries(root))
    os.chmod(exp / "domains.csv", 0o644)
    with open(exp / "domains.csv", "a", encoding="utf-8", newline="") as f:
        csv.writer(f).writerow(["edited-row-marker.example", "1"] + [""] * 11)
    capsys.readouterr()
    assert run_model(root, exp, fake) == 3
    assert "changed after it was exported" in capsys.readouterr().err
    assert not Fake.seen and not list(exp.glob("llm-*")) and len(audit_entries(root)) == n_entries


def test_enrich_run_records_the_questions_it_sent(tmp_path, fake):
    root = new_case(tmp_path)
    exp = export(root)
    assert run_model(root, exp, fake, "--only", "subjects") == 0
    entry = [e for e in audit_entries(root) if e["command"] == "sendgrid enrich-run"][-1]
    names = {Path(i["path"]).name for i in entry["inputs"]}
    assert names == {"subjects.csv", "export.json"}
    meta = json.loads((exp / "export.json").read_text(encoding="utf-8"))
    assert {Path(i["path"]).name: i["sha256"] for i in entry["inputs"]}["subjects.csv"] == meta["files"]["subjects.csv"]


# ----- B#7: enrich-import and enrich-run work together ----------------------------------------------------------------

def test_enrich_import_reads_only_new_answer_files(tmp_path, fake, capsys):
    root = new_case(tmp_path)
    exp = export(root)
    fill(exp)
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "skill"]) == 0
    assert run_model(root, exp, fake) == 0
    # The analyst corrects a row in the skill's file and imports again: only that file is read.
    p = exp / "filled" / "domains-01.csv"
    p.write_text(p.read_text(encoding="utf-8").replace("Skill Org 0,", "Corrected Org,"), encoding="utf-8")
    capsys.readouterr()
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "fixed a row"]) == 0
    out = capsys.readouterr()
    assert "subjects-01.csv (import 1)" in out.err and "from 1 file(s)" in out.out
    js, md = report(root)
    orgs = {r["organization"] for r in js["targeting"]["enrichment"]["domains"]["top"]}
    assert "Corrected Org" in orgs and "Model Org" not in orgs   # the latest import wins for each key
    # Nothing new: the message says what was imported, and when.
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "again"]) == 3
    err = capsys.readouterr().err
    assert "nothing new to import" in err and "domains-01.csv (import 3)" in err and "--files" in err
    assert main(["verify", str(root)]) == 0


def test_two_runs_without_import_then_choose_files(tmp_path, fake, capsys):
    root = new_case(tmp_path)
    exp = export(root)
    assert run_model(root, exp, fake, "--no-import") == 0
    assert run_model(root, exp, fake, "--no-import") == 0
    capsys.readouterr()
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "both"]) == 3
    err = capsys.readouterr().err
    assert "appears more than once" in err and "also in" in err and "--files" in err
    first = sorted((exp / "filled").glob("*-openai-compatible-*.csv"))
    names = sorted({p.name.split("-openai-compatible-")[1] for p in first})
    assert len(names) == 2
    chosen = [p.name for p in first if p.name.endswith(names[1])]
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "second run", "--files",
                 *chosen]) == 0
    entry = audit_entries(root)[-1]
    assert sorted(Path(i["path"]).name for i in entry["inputs"]) == sorted(chosen)
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "x", "--files",
                 str(exp / "domains.csv")]) == 3
    assert main(["verify", str(root)]) == 0


def report(root):
    assert main(["sendgrid", "report", str(root)]) in OK
    js = sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1]
    return json.loads(js.read_text(encoding="utf-8")), js.with_suffix(".md").read_text(encoding="utf-8")


# ----- B#8: verify re-checks the stored enrichment --------------------------------------------------------------------

def test_verify_detects_changed_or_unrecorded_enrichment(tmp_path, fake, capsys):
    root = new_case(tmp_path)
    exp = export(root)
    fill(exp)
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "skill"]) == 0
    imp = sorted((root / "analysis" / "valkyrie" / "enrichment").glob("import-*"))[-1]
    assert sorted(p.name for p in (imp / "answer-files").iterdir()) == ["domains-01.csv", "subjects-01.csv"]
    # Editing filled/ after the import is allowed (it is a new answer file); the import kept its own copy.
    (exp / "filled" / "domains-01.csv").write_text("key,organization\n", encoding="utf-8")
    assert main(["verify", str(root)]) == 0
    db = str(root / "analysis" / "valkyrie" / "evidence.duckdb")

    def sql(stmt):
        con = duckdb.connect(db)
        try:
            con.execute(stmt)
        finally:
            con.close()

    def problems():
        capsys.readouterr()
        rc = main(["verify", str(root)])
        return rc, capsys.readouterr().out
    key, org = store_rows(root, "SELECT key, organization FROM en_domain ORDER BY key LIMIT 1")[0]
    sql(f"UPDATE en_domain SET organization = 'Tampered Org' WHERE key = '{key}'")
    rc, out = problems()
    assert rc == 1 and "enrichment import 1: 1 stored domains answer(s) differ" in out and key in out
    sql(f"UPDATE en_domain SET organization = '{org}' WHERE key = '{key}'")
    assert problems()[0] == 0
    sql("UPDATE en_import SET enriched_by = 'someone else'")
    rc, out = problems()
    assert rc == 1 and "enriched_by in en_import differs" in out
    sql("UPDATE en_import SET enriched_by = 'skill'")
    sql("INSERT INTO en_import VALUES (7, '2026-01-01T00:00:00Z', 'x', 'forged', '[]')")
    sql("INSERT INTO en_subject VALUES (8, 'k', 'German', 't', 'unknown', '', 'x', 'low', '')")
    rc, out = problems()
    assert rc == 1 and "import 7 is not recorded by any audit entry" in out and "import 8, which en_import" in out
    sql("DELETE FROM en_import WHERE import_id = 7")
    sql("DELETE FROM en_subject WHERE import_id = 8")
    sql("DELETE FROM en_domain WHERE import_id = 1")
    rc, out = problems()
    assert rc == 1 and "stored domains answer(s) differ" in out
    # The import's copy of an answer file is hashed like any output.
    sql("DELETE FROM en_import")
    rc, out = problems()
    assert "import 1 is recorded in the audit log" in out and "but is not in the store" in out


def test_an_import_the_audit_log_cannot_record_is_taken_out_of_the_store(tmp_path, monkeypatch, capsys):
    root = new_case(tmp_path)
    exp = export(root)
    fill(exp)
    real = cli._audit

    def failing(case, command, *a, **k):
        if command == "sendgrid enrich-import":
            raise cli.CaseError("disk full (simulated)")
        return real(case, command, *a, **k)
    monkeypatch.setattr(cli, "_audit", failing)
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "t"]) == 3
    assert store_rows(root, "SELECT count(*) FROM en_import")[0][0] == 0
    monkeypatch.setattr(cli, "_audit", real)
    assert main(["verify", str(root)]) == 0


# ----- B#9: paths ---------------------------------------------------------------------------------------------------

def test_relative_export_path_and_readme_command(tmp_path, monkeypatch):
    root = new_case(tmp_path)
    exp = export(root)
    fill(exp)
    readme = (exp / "README.md").read_text(encoding="utf-8")
    assert f'enrich-import CASE "{exp}"' in readme
    monkeypatch.chdir(tmp_path)   # not the case directory
    assert main(["sendgrid", "enrich-import", str(root), str(exp.relative_to(root)), "--enriched-by", "x"]) == 0


# ----- B#10: folders created in the same second -----------------------------------------------------------------------

def test_commands_in_the_same_second_get_their_own_folders(tmp_path, fake, monkeypatch):
    monkeypatch.setattr(cli, "_stamp", lambda: "20990101T000000Z")
    root = new_case(tmp_path)
    exports = [export(root) for _ in range(3)]
    assert [e.name for e in exports] == ["export-20990101T000000Z", "export-20990101T000000Z_02",
                                         "export-20990101T000000Z_03"]
    exp = exports[0]
    fill(exp)
    for i in range(3):
        assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", f"r{i}", "--files",
                     "domains-01.csv"]) == 0
    assert run_model(root, exp, fake, "--only", "domains", "--no-import") == 0
    assert run_model(root, exp, fake, "--only", "domains", "--no-import") == 0
    assert len(list(exp.glob("llm-*"))) == 2
    assert len(list((exp / "filled").glob("domains-openai-compatible-*.csv"))) == 2
    for _ in range(2):
        assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    assert len(list((root / "analysis" / "valkyrie" / "enrichment").glob("import-*"))) == 3
    assert len(list((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))) == 2
    assert main(["verify", str(root)]) == 0


# ----- B#11: no answers, no import ------------------------------------------------------------------------------------

def test_a_run_with_every_answer_rejected_warns_and_imports_nothing(tmp_path, fake, capsys):
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = "bad"
    capsys.readouterr()
    assert run_model(root, exp, fake, "--only", "domains") == 1
    err = capsys.readouterr().err
    assert "rejected after one retry" in err and "no valid answer, so nothing was imported" in err
    assert store_rows(root, "SELECT count(*) FROM en_import") is None
    assert not list((exp / "filled").glob("*.csv"))
    js, md = report(root)
    assert js["targeting"]["enrichment"] is None


# ----- B#12: retire the restricted export -----------------------------------------------------------------------------

def test_recipients_delete_retires_a_restricted_folder(tmp_path, capsys):
    root = new_case(tmp_path)
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    d = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    # A folder holding something no audit entry recorded is not deleted.
    (d / "notes.txt").write_text("x", encoding="utf-8")
    capsys.readouterr()
    assert main(["sendgrid", "recipients", str(root), "--delete", str(d)]) == 3
    assert "notes.txt" in capsys.readouterr().err and (d / "recipients.csv").is_file()
    (d / "notes.txt").unlink()
    assert main(["sendgrid", "recipients", str(root), "--delete", str(root / "reports")]) == 3
    files = sorted(p.name for p in d.iterdir())
    assert main(["sendgrid", "recipients", str(root), "--delete", str(d.relative_to(root))]) == 0
    assert not d.exists()
    entry = audit_entries(root)[-1]
    assert entry["command"] == "sendgrid recipients (delete)" and not entry["outputs"]
    assert sorted(Path(x["path"]).name for x in entry["result"]["deleted"]) == files
    assert all(x["sha256"] == x["recorded_sha256"] for x in entry["result"]["deleted"])
    capsys.readouterr()
    assert main(["verify", str(root)]) == 0
    assert main(["sendgrid", "recipients", str(root), "--delete", str(d)]) == 3
    # Restoring a deleted file is reported: the log says it is gone.
    d.mkdir(mode=0o700)
    (d / "recipients.csv").write_text("email\n", encoding="utf-8")
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    assert "recorded as deleted" in capsys.readouterr().out
    with pytest.raises(SystemExit) as e:
        main(["sendgrid", "recipients", str(root)])
    assert e.value.code == 2


# ----- privacy: senders that are recipients, and recipient details in example subjects --------------------------------

def test_enrichment_export_masks_recipient_senders_and_example_subjects(tmp_path, fake, monkeypatch):
    root = new_case(tmp_path)
    exp = export(root)
    subjects = read(exp / "subjects.csv")
    senders = {r["sender"] for r in subjects}
    assert "<recipient address>@beta-industries.example" in senders
    assert not any("jane.doe" in s for s in senders)
    meta = json.loads((exp / "export.json").read_text(encoding="utf-8"))
    assert meta["privacy"]["senders_shown_as_recipient_address"] >= 1
    personal = next(r for r in subjects if "<rcpt-mailbox>" in r["template"])
    ex = personal["example_subject"]
    assert "<rcpt-mailbox>" in ex and "<rcpt-domain>" in ex and ex.endswith("is full"), ex
    text = "\n".join(p.read_text(encoding="utf-8") for p in exp.iterdir() if p.is_file())
    for email, first in PEOPLE:
        lp = email.split("@")[0]
        assert email not in text and lp not in text and f"{first}," not in text
    # The model is sent the masked values only.
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", "sk-FAKE-privacy")
    assert run_model(root, exp, fake) == 0
    sent = json.dumps([r["body"] for r in Fake.seen])
    for email, first in PEOPLE:
        assert email not in sent and email.split("@")[0] not in sent
    # The report's enrichment section and enriched_campaigns.csv show the same masked example subject.
    js, md = report(root)
    shown = [r["example_subject"] for r in js["targeting"]["enrichment"]["campaigns"]["top"]]
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-*"))[-1]
    shown += [r["example_subject"] for r in read(res / "enriched_campaigns.csv")]
    assert any("<rcpt-mailbox>" in s for s in shown)
    for email, first in PEOPLE:
        lp, dom = email.split("@")
        assert not any(lp in s or dom in s or f"{first}," in s for s in shown)
    # The restricted export lists the sender in full.
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    d = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    rows_ = {r["from_address"]: r for r in read(d / "senders_also_recipients.csv")}
    assert set(rows_) == {SPOOFED}
    r = rows_[SPOOFED]
    assert int(r["records"]) == 2 * 2 * len(PEOPLE) + 1 and int(r["from_values"]) == 3
    assert int(r["records_sent_to_this_address"]) == 2 * 2   # the records withheld as "same as the recipient"
    assert int(r["recipients"]) == len(PEOPLE) + 1
    assert stat.S_IMODE(os.stat(d / "senders_also_recipients.csv").st_mode) == 0o600
    assert main(["verify", str(root)]) == 0


# ----- second review: placeholder keys, --timeout bounds, slow replies ------------------------------------------------

def test_a_short_placeholder_key_is_not_scrubbed_from_answers_or_the_transcript(tmp_path, fake, monkeypatch):
    # Finding: with VALKYRIE_LLM_API_KEY=test, 'uni-test' and 'test or probe message' were rewritten to '<api key>',
    # mangling stored answers, rejecting one answer and changing the transcript's copy of the request.
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", "test")
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = "echo"   # notes 'echo test': the placeholder key is not a secret, so this is an ordinary answer
    assert run_model(root, exp, fake) == 0
    keys = {k for (k,) in store_rows(root, "SELECT key FROM en_domain")}
    assert "uni-test.example" in keys and len(keys) == len(read(exp / "domains.csv"))
    assert store_rows(root, "SELECT DISTINCT notes FROM en_domain") == [("echo test",)]
    sent = [json.loads(r["body"]) for r in Fake.seen if r["method"] == "POST"]
    tr = [json.loads(x)["request"]
          for x in next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8").splitlines()]
    assert tr == sent and "test or probe message" in json.dumps(tr)
    assert "<api key>" not in case_files_text(root)


@pytest.mark.parametrize("value", ["inf", "nan", "1e9", "0", "-1"])
def test_timeout_must_be_a_bounded_positive_number(tmp_path, fake, monkeypatch, capsys, value):
    # Finding: --timeout inf ended with 'unexpected OverflowError' after an llm-* folder and an audit entry existed.
    root = new_case(tmp_path)
    exp = export(root)
    before = len(audit_entries(root))
    capsys.readouterr()
    assert run_model(root, exp, fake, "--timeout", value) == 3
    err = capsys.readouterr().err
    assert "--timeout must be more than 0 and at most 3600 seconds" in err and "unexpected" not in err
    assert not list(exp.glob("llm-*")) and not Fake.seen and len(audit_entries(root)) == before


def test_a_slow_reply_is_cut_off_when_the_timeout_is_up(tmp_path, monkeypatch, capsys):
    # Finding: --timeout limited each socket read, so a server sending one byte per second kept a '--timeout 3' run
    # going indefinitely.
    class Drip(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", 0)))
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", "100000")
            self.end_headers()
            try:
                for _ in range(300):
                    self.wfile.write(b" ")
                    self.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Drip)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        root = new_case(tmp_path)
        exp = export(root)
        capsys.readouterr()
        t = time.monotonic()
        rc = main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                   f"http://127.0.0.1:{srv.server_address[1]}/v1", "--model", "fake", "--only", "domains",
                   "--batch", "100", "--timeout", "0.5", "--no-import"])
        elapsed = time.monotonic() - t
    finally:
        srv.shutdown()
    assert rc == 1
    assert elapsed < 10, elapsed          # 3 tries of at most 0.5 s each, not 30 s of dripping per try
    assert "no complete reply within 0.5 seconds" in capsys.readouterr().err
    tr = [json.loads(x) for x in next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8").splitlines()]
    assert len(tr) == llm.NETWORK_TRIES and all("no complete reply" in r["error"] for r in tr)


def test_a_lone_surrogate_in_an_answer_is_replaced_not_a_crash(tmp_path, fake):
    """JSON can carry a lone surrogate, which no UTF-8 file can hold: it becomes U+FFFD and the run completes."""
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = "surrogate"
    assert run_model(root, exp, fake, "--only", "domains") == 0
    filled = list((exp / "filled").glob("domains-openai-compatible-*.csv"))
    assert len(filled) == 1
    rows = read(filled[0])
    assert rows and all(r["description"] == "d\ufffdx" for r in rows)
    assert main(["verify", str(root)]) == 0


# ----- final review: enrichment ---------------------------------------------------------------------------------------

def test_enrichment_values_are_labeled_in_the_json_report_and_every_enrichment_csv(tmp_path):
    """Problem 2: the JSON block and the CSV tables carried no 'model-generated, unverified' label, and sectors.csv
    mixed the offline consumer-mailbox classification with model-supplied sectors in one column."""
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    data = rows() + [ev(T0 + 9000, 900, "processed", "kim.lee@gmail.com", "Shared document", SPOOFED)]
    src = write_csv(root / "evidence" / "activity.csv", data)
    assert main(["intake", str(root), str(src), "--source", "sendgrid-activity-csv", "--filter", "key test"]) in OK
    exp = export(root)
    doms = read(exp / "domains.csv")
    write(exp / "filled" / "domains-01.csv", D_HEAD, [[doms[0]["key"], "Org", "d", "technology", "", "low", ""]])
    subs = read(exp / "subjects.csv")
    write(exp / "filled" / "subjects-01.csv", S_HEAD, [[subs[0]["key"], "German", "t", "unknown", "", "x", "low", ""]])
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "analyst"]) == 0
    js, md = report(root)
    en = js["targeting"]["enrichment"]
    assert en["label"] == "model-generated, unverified" and "have not been verified" in en["note"]
    assert en["imports"][0]["enriched_by"] == "analyst"
    assert all(r["source"] == "model-generated, unverified" for r in en["domains"]["top"] + en["campaigns"]["top"])
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-*"))[-1]
    for name in ("enriched_domains.csv", "enriched_campaigns.csv"):
        got = read(res / name)
        assert got and {r["source"] for r in got} == {"model-generated, unverified"}, name
    sectors = {r["sector"]: r["source"] for r in read(res / "sectors.csv")}
    assert sectors == {"technology": "model-generated, unverified",
                       "consumer or ISP mailbox (offline classification)": "offline classification",
                       "(not enriched)": "none (not enriched)"}
    intents = {r["intent"]: r["source"] for r in read(res / "intents.csv")}
    assert intents["unknown"] == "model-generated, unverified" and intents["(not enriched)"] == "none (not enriched)"
    assert {r["source"] for r in en["sectors"]} == set(sectors.values())
    assert "Model-assisted enrichment (model-generated, unverified)" in md
    assert main(["verify", str(root)]) == 0


def test_enrich_run_neutralizes_formulas_in_its_answer_files(tmp_path, fake):
    """Problem 4: filled/*.csv held a model's '=cmd|...' raw, unlike every other CSV output."""
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = "formula"
    assert run_model(root, exp, fake) == 0
    for p in (exp / "filled").glob("*-openai-compatible-*.csv"):
        for r in read(p):
            for c, v in r.items():
                assert not v.startswith(("=", "+", "-", "@")) and "; =" not in v, (p.name, c, v)
    subj = read(next((exp / "filled").glob("subjects-openai-compatible-*.csv")))
    assert {r["translation_en"] for r in subj} == {"'" + FORMULA}
    dom = read(next((exp / "filled").glob("domains-openai-compatible-*.csv")))
    assert {(r["description"], r["notes"]) for r in dom} == {("'+SUM(1+1)", "ok; '=1+2")}
    # Imported and stored as written; the report's tables and verify agree with them.
    assert store_rows(root, "SELECT DISTINCT translation_en FROM en_subject") == [("'" + FORMULA,)]
    report(root)
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-*"))[-1]
    assert {r["translation_en"] for r in read(res / "enriched_campaigns.csv")} == {"'" + FORMULA}
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("form", ["query", "userinfo", "fragment", "key-in-path"])
def test_a_base_url_holding_a_credential_query_or_fragment_is_refused_unshown(tmp_path, fake, monkeypatch, capsys,
                                                                               form):
    """Problem 5: a --base-url with a query string or user:password was stored verbatim in the audit log and the
    transcript, and a query string ended up in the middle of the request path."""
    key = "sk-FAKE-gateway-0123456789abcdefXYZ"   # made up
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", key)
    secret = "gwKEY-0123456789abcdefXYZ"            # made up
    host = fake.split("//", 1)[1]
    url = {"query": f"{fake}/v1?api_key={secret}", "userinfo": f"http://bob:{secret}@{host}/v1",
           "fragment": f"{fake}/v1#{secret}", "key-in-path": f"{fake}/{key}/v1"}[form]
    root = new_case(tmp_path)
    exp = export(root)
    before = len(audit_entries(root))
    capsys.readouterr()
    rc = main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url", url,
               "--model", "fake"])
    out = capsys.readouterr()
    assert rc == 3 and "--base-url" in out.err and "not shown" in out.err
    assert not Fake.seen and not list(exp.glob("llm-*")) and len(audit_entries(root)) == before
    for s in (secret, key):
        assert s not in out.out + out.err and s not in case_files_text(root)


@pytest.mark.parametrize("form", sorted(REENCODE))
def test_a_reply_holding_the_key_reencoded_or_split_is_refused(tmp_path, fake, monkeypatch, capsys, form):
    """Problem 1: the reply secret check matched contiguous forms only: the key percent-encoded, split across two
    answers or into pieces, with a line break or hyphen inserted, base64-encoded, reversed or with zero-width spaces
    between its characters was imported and reached the report JSON and the results CSV."""
    key = "sk-FAKE-reenc/0123456789+abcdefXYZ=="   # made up; '/', '+' and '=' change when percent-encoded
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", key)
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode, Fake.extra = "reencode", form
    capsys.readouterr()
    assert run_model(root, exp, fake, "--only", "domains") == 1
    out = capsys.readouterr()
    assert "contains the API key, so it was neither used nor kept" in out.err
    assert not list((exp / "filled").glob("*.csv")) and store_rows(root, "SELECT * FROM en_domain") is None
    text = case_files_text(root)
    for piece in REENCODE[form](key) + [key]:
        assert len(piece) < 12 or piece not in text, piece
    tr = [json.loads(x) for x in next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8").splitlines()]
    assert tr and all("contains the API key" in r["error"] and "response" not in r for r in tr)
    assert main(["verify", str(root)]) == 0


def test_the_secret_check_reads_reencoded_forms_of_credentials_too():
    """Problem 1, cases A and C: a Bedrock API key or session token echoed percent-encoded, as unit checks of the
    reply check for a cloud credential; an ordinary reply passes."""
    from valkyrie_ir.sendgrid import cloud_auth
    token = "ABSKFAKEbedrockAPIkey0123456789abc+def/ghi=="   # made up
    cloud_auth.remember(token)
    reply = {"choices": [{"message": {"content": json.dumps(
        {"answers": [{"key": "acme-corp.example", "notes": urllib.parse.quote(token, safe="")}]})}}]}
    raw = json.dumps(reply)
    assert llm._held_secret(raw, reply, object()) is None
    assert llm._reply_secret("openai", raw, reply, object()) == "a credential"
    ok = {"choices": [{"message": {"content": json.dumps(
        {"answers": [{"key": "acme-corp.example", "organization": "Acme Corporation", "notes": "abc def ghi"}]})}}]}
    assert llm._reply_secret("openai", json.dumps(ok), ok, object()) is None
    assert llm._hidden_secret(["x " + token[::-1]], None, object()) == "a credential"


def test_verify_compares_stored_answers_exactly(tmp_path, capsys):
    """Problem 6: verify compared the store through the CSV sanitizer, so an added apostrophe, a bidi control
    character or a space turned into a line break went undetected."""
    root = new_case(tmp_path)
    exp = export(root)
    k = read(exp / "domains.csv")[0]["key"]
    write(exp / "filled" / "domains-01.csv", D_HEAD,
          [[k, "Org", 'A synthetic, test "organization". Second line.', "other", "", "low",
            '=HYPERLINK("http://x.example","click")']])
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "t", "--files",
                 "domains-01.csv"]) == 0
    imp = sorted((root / "analysis" / "valkyrie" / "enrichment").glob("import-*"))[-1]
    meta = json.loads((imp / "import.json").read_text(encoding="utf-8"))
    assert set(meta["stored_sha256"]) == {"domains", "subjects"}
    db = str(root / "analysis" / "valkyrie" / "evidence.duckdb")

    def sql(stmt, params=()):
        con = duckdb.connect(db)
        try:
            con.execute(stmt, list(params))
        finally:
            con.close()
    notes, desc = store_rows(root, "SELECT notes, description FROM en_domain")[0]
    for column, changed in (("notes", "'" + notes), ("description", desc.replace(", ", "," + "\u202e", 1)),
                            ("description", desc.replace(" ", "\n", 1))):
        sql(f"UPDATE en_domain SET {column} = ?", [changed])
        capsys.readouterr()
        assert main(["verify", str(root)]) == 1, column
        assert "stored domains answers differ from what the import stored" in capsys.readouterr().out
        sql(f"UPDATE en_domain SET {column} = ?", [notes if column == "notes" else desc])
        assert main(["verify", str(root)]) == 0


def test_retry_feedback_never_quotes_model_supplied_keys_or_values(tmp_path, fake, capsys):
    """Privacy problem 5: the retry quoted a rejected vocabulary value and an unknown key, which held recipient names
    and a recipient address written 'name at domain', into the next request and the transcript."""
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = "badvocab"
    assert run_model(root, exp, fake) == 1
    bodies = [r["body"] for r in Fake.seen if r["method"] == "POST"]
    retry = [b for b in bodies if "rejected for these reasons" in b]
    assert retry and any("intent is not one of the allowed values" in b for b in retry)
    assert any("an answer has a key that is not one of the rows sent" in b for b in retry)
    tr = next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8")
    for b in retry + [json.dumps(json.loads(x)["request"], ensure_ascii=False) for x in tr.splitlines()]:
        assert "Jane Doe john.smith" not in b and "jane.doe at beta-industries" not in b
    # An answer file quoting such values in import problems: the address is not shown, names are masked.
    k = read(exp / "subjects.csv")[0]["key"]
    write(exp / "filled" / "subjects-x.csv", S_HEAD,
          [["jane.doe at beta-industries.example", "German", "t", "unknown", "", "x", "low", ""],
           [k, "German", "t", "Jane Doe", "", "x", "low", ""]])
    capsys.readouterr()
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "t", "--files",
                 "subjects-x.csv"]) == 3
    err = capsys.readouterr().err
    assert "line 2: key (not shown: it holds a recipient address) is not in the export" in err
    assert "line 3: intent" in err and "is not an allowed value" in err
    assert "jane.doe" not in err and "Jane Doe" not in err


def test_the_transcript_reads_json_escaped_addresses_and_names(tmp_path, fake):
    """Privacy problem 6: a reply whose answers' JSON wrote a recipient address and name with \\u escapes was kept
    unmasked in the transcript, because the transcript was cleaned on the escaped text."""
    root = new_case(tmp_path)
    exp = export(root)
    Fake.mode = "escaped"
    assert run_model(root, exp, fake) == 1   # the answers hold a recipient address: rejected, nothing imported
    assert Fake.replies and all(b"\\\\u0040" in r for r in Fake.replies)
    recs = [json.loads(x) for x in next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8").splitlines()]
    assert recs and all("response" in r for r in recs)
    for r in recs:
        said = llm._text("openai-compatible", r["response"])
        decoded = json.dumps(llm._answers_obj(said), ensure_ascii=False)
        assert "john.smith@" not in decoded and "jane doe" not in decoded.lower(), decoded[:300]
        assert "<email>" in decoded and r["response_masked"]
    assert store_rows(root, "SELECT count(*) FROM en_import") is None


def test_a_note_holding_a_recipient_address_never_blocks_the_report(tmp_path, monkeypatch, capsys):
    """Privacy problem 7: a note naming a recipient as 'name at domain' refused every later report (exit 3), also
    after the note was corrected, because the annotation history keeps the old value; the refusal named a line of a
    file it had deleted."""
    from valkyrie_ir.sendgrid import privacy
    root = new_case(tmp_path)
    assert main(["evidence", "annotate", str(root), "1", "--note",
                 "reported by jane.doe at beta-industries.example"]) == 0
    js, md = report(root)
    shown = json.dumps(js["evidence"])
    assert "jane.doe" not in shown and "reported by <email>" in shown
    assert main(["evidence", "annotate", str(root), "1", "--note", "reported by the customer"]) == 0
    js, md = report(root)
    ev1 = js["evidence"][0]
    assert ev1["note"] == "reported by the customer"
    assert [a["changes"]["note"]["new"] for a in ev1["annotations"]] == ["reported by <email>",
                                                                          "reported by the customer"]
    assert "jane.doe" not in json.dumps(js) + md
    # A value that still holds a recipient address once cleaned (a form the gate reads but cannot mask in place) is
    # withheld, and section 1 names the evidence and the field instead of refusing the report.
    real = privacy.Gate.clean
    monkeypatch.setattr(privacy.Gate, "clean", lambda self, s: (s, True) if "MARKER" in s else real(self, s))
    assert main(["evidence", "annotate", str(root), "1", "--filter", "MARKER at filter"]) == 0
    capsys.readouterr()
    js, md = report(root)
    err = capsys.readouterr().err
    assert js["evidence"][0]["filter"] == "<withheld: holds a recipient address>"
    assert "MARKER" not in json.dumps(js) + md
    assert "NOTE: Evidence details hold a recipient address" in err
    assert "evidence 1: annotation history (filter), filter." in err
    assert main(["verify", str(root)]) == 0
