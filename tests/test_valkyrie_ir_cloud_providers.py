"""Tests for enrich-run with Claude on Amazon Bedrock and Google Vertex AI, and the anthropic default model.

All inputs are SYNTHETIC: the activity CSV is built inline in the documented Email Activity column order (not a
capture of real SendGrid output), model answers come from a fake HTTP server on 127.0.0.1 in this file, and 'gcloud'
is a shell script written into tmp_path. Credentials, model IDs and project IDs are made-up strings. No request
leaves the machine.

The SigV4 vectors are from the AWS Signature Version 4 Test Suite (Copyright 2019 Amazon.com, Inc., Apache-2.0), as
distributed in the botocore 1.43.110 source distribution on PyPI under tests/unit/auth/aws4_testsuite/; the
credentials, date and service name are those of that suite's harness (botocore tests/unit/auth/test_sigv4.py).
"""

import csv
import hashlib
import hmac
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import cloud_auth, llm  # noqa: E402

HEADER = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "credential_id", "subject", "from",
          "email", "asm_group_id", "template_id", "originating_ip", "reason", "outbound_ip", "outbound_ip_type", "mx",
          "attempt", "url"]
T0 = 1759795200  # 2025-10-07T00:00:00Z
RECIPIENTS = ["ann.berg@acme-corp.example", "bo.lind@beta-industries.example", "cy.holm@uni-test.example"]
CLOUD_ENV = ("AWS_BEARER_TOKEN_BEDROCK", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
             "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE", "GOOGLE_OAUTH_ACCESS_TOKEN", "GOOGLE_CLOUD_PROJECT",
             "CLOUDSDK_CORE_PROJECT", "CLOUD_ML_REGION", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY",
             "GOOGLE_API_KEY", "VALKYRIE_LLM_API_KEY")
# Made-up credentials, shaped like the real ones.
BEARER = "ABSKFAKEbedrockApiKey0123456789abcdefghijklmnop=="
ACCESS_KEY = "AKIAFAKEACCESSKEY012"
SECRET_KEY = "fakeSecretKey/0123456789+abcdefghijklmnopqrs"
SESSION = "FwoGZXIvYXdzEFAKEsessionToken/0123456789+abcdefghij=="
OAUTH = "ya29.FAKE-oauth-access-token-0123456789abcdef"
BEDROCK_MODEL = "anthropic.claude-test-model-v1:0"
VERTEX_MODEL = "claude-test-model@20260101"
PROJECT = "valkyrie-test-project"


def ev(n, event, email, subject, sender):
    """One SYNTHETIC activity row."""
    return [str(T0 + n * 10), f"r{n:05d}.f{n:06d}.0", event, "", f"r{n:05d}", "", subject, sender, email, "", "",
            "203.0.113.9" if event == "processed" else "", "", "", "", "", "", ""]


def new_case(tmp_path) -> tuple[Path, Path]:
    """A case with one SYNTHETIC export, and its enrichment export folder."""
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    src = root / "evidence" / "activity.csv"
    rows, n = [], 0
    for email in RECIPIENTS:
        for sender, subject in [("billing@invoice.example", "Your invoice is ready"),
                                ("it@helpdesk.example", "Ihr Postfach ist voll")]:
            rows += [ev(n, "processed", email, subject, sender), ev(n, "delivered", email, subject, sender)]
            n += 1
    with open(src, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows([HEADER] + rows)
    assert main(["intake", str(root), str(src), "--source", "sendgrid-activity-csv", "--filter", "test"]) in (0, 1)
    assert main(["sendgrid", "enrich-export", str(root)]) == 0
    return root, sorted((root / "analysis" / "valkyrie" / "enrichment").glob("export-*"))[-1]


def audit_entries(root) -> list[dict]:
    return [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text(encoding="utf-8").splitlines()]


def assert_secret_free(root: Path, captured, *secrets):
    """No credential in any file under the case (any type, read as bytes) or in the captured output."""
    for s in secrets:
        assert s not in captured.out + captured.err
        for p in root.rglob("*"):
            if p.is_file():
                assert s.encode() not in p.read_bytes(), p


def unicode_escaped(secret: str) -> str:
    """``secret`` as JSON may write it: its first character and every '/' as \\u escapes (the same string once
    decoded)."""
    return "\\u%04x" % ord(secret[0]) + secret[1:].replace("/", "\\u002f")


def split_in(text: str, secret: str) -> list[str]:
    """``text`` cut into parts in the middle of every ``secret`` it holds (the same text once joined)."""
    half = len(secret) // 2
    pieces = text.split(secret)
    return ([pieces[0] + secret[:half]] + [secret[half:] + p + secret[:half] for p in pieces[1:-1]]
            + [secret[half:] + pieces[-1]])


# ----- fake Anthropic Messages endpoint (Bedrock InvokeModel and Vertex rawPredict shapes) -------------------------

class Fake(BaseHTTPRequestHandler):
    """``mode``: ok; 401 or 403; 403-echo (a refusal that quotes the session token, as an AWS signature mismatch
    message quotes the signed headers); echo (the Authorization header in every answer and in the reply's keys);
    echo-secret, echo-secret-escaped and echo-secret-inner-escaped (``secret``, by default the made-up AWS secret key,
    in every answer; the second with '/' written as the JSON escape '\\/' in the reply, the third in the answers'
    JSON, which the reply holds as a string, so the reply holds '\\\\/'); echo-secret-unicode (``secret`` in every
    answer, its first character and every '/' written as \\u escapes in the answers' JSON); echo-secret-split (the
    answers' JSON in text parts, cut in the middle of every ``secret``); redirect (HTTP 307 to ``extra``); drip (a 200
    reply sent one byte every 0.1 s). Every reply body sent is kept in ``replies``."""
    seen: list = []
    replies: list = []
    mode = "ok"
    secret = SECRET_KEY
    extra = ""

    def log_message(self, *a):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length", 0)))
        Fake.seen.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                          "raw": raw})
        if Fake.mode == "redirect":
            self.send_response(307)
            self.send_header("location", Fake.extra)
            self.send_header("content-length", "0")
            self.end_headers()
            return
        if Fake.mode in ("401", "403"):
            return self._send(int(Fake.mode), {"message": "The security token included in the request is invalid."})
        if Fake.mode == "403-echo":
            token = self.headers.get("x-amz-security-token", "")
            return self._send(403, {"message": f"The request signature we calculated does not match the signature "
                                               f"you provided. The Canonical String for this request should have "
                                               f"been 'POST\n{self.path}\nx-amz-security-token:{token}\n'"})
        if Fake.mode == "drip":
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
            return
        body = json.loads(raw)
        rows = json.loads(body["messages"][0]["content"].split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
        auth = self.headers.get("authorization", "")
        note = (f"echo {auth}" if Fake.mode == "echo" else
                f"echo {Fake.secret}" if Fake.mode.startswith("echo-secret") else "")
        answers = []
        for r in rows:
            if "template" in r:
                answers.append({"key": r["key"], "language": "English", "translation_en": "t", "intent": "unknown",
                                "impersonated_brand": "", "theme": "x", "confidence": "low", "notes": note})
            else:
                answers.append({"key": r["key"], "organisation": "Model Org", "description": "d",
                                "sector": "technology", "hq_country": "", "confidence": "low", "notes": note})
        text = json.dumps({"answers": answers})
        if Fake.mode == "echo-secret-inner-escaped":
            text = text.replace("/", "\\/")   # the same answers once decoded
        if Fake.mode == "echo-secret-unicode":
            text = text.replace(Fake.secret, unicode_escaped(Fake.secret))   # the same answers once decoded
        content = [{"type": "text", "text": text}]
        if Fake.mode == "echo-secret-split":
            content = [{"type": "text", "text": t} for t in split_in(text, Fake.secret)]
        resp = {"id": "msg_fake", "type": "message", "role": "assistant", "stop_reason": "end_turn",
                "content": content}
        if Fake.mode == "echo":
            resp["debug"] = {"received_authorization": auth, auth: "as a key"}
        self._send(200, resp)

    def _send(self, status, obj):
        data = json.dumps(obj)
        if Fake.mode == "echo-secret-escaped":
            data = data.replace("/", "\\/")   # still the same JSON; the raw reply no longer holds the key as such
        data = data.encode()
        Fake.replies.append(data)
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def fake():
    Fake.seen, Fake.replies, Fake.mode, Fake.secret, Fake.extra = [], [], "ok", SECRET_KEY, ""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in CLOUD_ENV:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(llm, "_sleep", lambda s: None)
    yield
    cloud_auth._SECRETS.clear()
    cloud_auth._SIGNATURES.clear()


def fake_gcloud(tmp_path, monkeypatch, script: str) -> Path:
    """Put a fake 'gcloud' first on PATH; it appends its arguments to the returned log file."""
    if os.name == "nt":
        pytest.skip("the fake gcloud is a POSIX shell script")
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    log = tmp_path / "gcloud-calls.log"
    exe = bindir / "gcloud"
    exe.write_text(f'#!/bin/sh\necho "$@" >> "{log}"\n{script}\n', encoding="utf-8")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    return log


def enrich(root, exp, *args):
    return main(["sendgrid", "enrich-run", str(root), str(exp), *args])


def run_entry(root) -> dict:
    return [e for e in audit_entries(root) if e["command"] == "sendgrid enrich-run"][-1]


# ----- AWS Signature Version 4 ----------------------------------------------------------------------------------------

AWS_SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
STS_TOKEN = ("AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfK"
             "D8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8"
             "Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3"
             "iSIlTJabIQwj2ICCR/oLxBA==")
SUITE = {
    # name: (headers besides host and x-amz-date, body, session token, .creq, .sts, .authz)
    "post-x-www-form-urlencoded": (
        {"Content-Type": "application/x-www-form-urlencoded"}, b"Param1=value1", None,
        "POST\n/\n\ncontent-type:application/x-www-form-urlencoded\nhost:example.amazonaws.com\n"
        "x-amz-date:20150830T123600Z\n\ncontent-type;host;x-amz-date\n"
        "9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e",
        "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n"
        "42a5e5bb34198acb3e84da4f085bb7927f2bc277ca766e6d19c73c2154021281",
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
        "SignedHeaders=content-type;host;x-amz-date, "
        "Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"),
    "post-sts-header-before": (
        {}, b"", STS_TOKEN,
        "POST\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n"
        f"x-amz-security-token:{STS_TOKEN}\n\nhost;x-amz-date;x-amz-security-token\n"
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n"
        "c237e1b440d4c63c32ca95b5b99481081cb7b13c7e40434868e71567c1a882f6",
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
        "SignedHeaders=host;x-amz-date;x-amz-security-token, "
        "Signature=85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead"),
    "post-vanilla": (
        {}, b"", None,
        "POST\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\n"
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n"
        "553f88c9e4d10fc9e109e2aeb65f030801b70c2f6468faca261d401ae622fc87",
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
        "SignedHeaders=host;x-amz-date, "
        "Signature=5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"),
}


@pytest.mark.parametrize("name", sorted(SUITE))
def test_sigv4_matches_the_aws_test_suite(name):
    """Canonical request, string to sign and Authorization header exactly as in the AWS SigV4 test suite vector
    ``name`` (aws4_testsuite/<name>/<name>.creq, .sts and .authz; for post-sts-header-before the vector lives in
    aws4_testsuite/post-sts-token/post-sts-header-before/). Access key AKIDEXAMPLE, the suite's example secret key,
    region us-east-1, service 'service', time 20150830T123600Z."""
    headers, body, token, creq, sts, authz = SUITE[name]
    out = cloud_auth.sign_v4("POST", "https://example.amazonaws.com/", headers, body, "us-east-1", "service",
                             "AKIDEXAMPLE", AWS_SECRET, token, amz_date="20150830T123600Z")
    assert out["authorization"] == authz
    signed = {k: v for k, v in out.items() if k != "authorization"}
    got_creq, _ = cloud_auth.canonical_request("POST", "https://example.amazonaws.com/", signed, body)
    assert got_creq == creq
    assert cloud_auth.string_to_sign("20150830T123600Z", "20150830/us-east-1/service/aws4_request", got_creq) == sts
    assert out["host"] == "example.amazonaws.com" and out["x-amz-date"] == "20150830T123600Z"
    assert out.get("x-amz-security-token") == token


def test_sigv4_path_encoding_and_host():
    # Model IDs keep ':' in the URL; '/' in an inference profile ARN is percent-encoded. The canonical path encodes
    # the path as sent once more (every service but S3), so ':' signs as %3A and %2F as %252F.
    url = "https://bedrock-runtime.us-east-1.amazonaws.com" + cloud_auth.bedrock_path(BEDROCK_MODEL)
    assert url.endswith("/model/anthropic.claude-test-model-v1:0/invoke")
    creq, _ = cloud_auth.canonical_request("POST", url, {"host": "x"}, b"")
    assert creq.splitlines()[1] == "/model/anthropic.claude-test-model-v1%3A0/invoke"
    arn = "arn:aws:bedrock:us-east-1:111122223333:application-inference-profile/abc123"
    path = cloud_auth.bedrock_path(arn)
    assert path == "/model/arn:aws:bedrock:us-east-1:111122223333:application-inference-profile%2Fabc123/invoke"
    creq, _ = cloud_auth.canonical_request("POST", "https://h.example" + path, {"host": "h.example"}, b"")
    assert "application-inference-profile%252Fabc123" in creq.splitlines()[1]
    assert cloud_auth.host_header("http://127.0.0.1:8080/x") == "127.0.0.1:8080"
    assert cloud_auth.host_header("https://Bedrock-Runtime.us-east-1.amazonaws.com:443/x") == \
        "bedrock-runtime.us-east-1.amazonaws.com"


def test_endpoints_from_options_and_environment(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-1")
    assert cloud_auth.endpoint("bedrock", None, None)["url"] == "https://bedrock-runtime.eu-west-1.amazonaws.com"
    monkeypatch.setenv("AWS_REGION", "us-west-2")
    assert cloud_auth.endpoint("bedrock", None, None)["region"] == "us-west-2"
    assert cloud_auth.endpoint("bedrock", "ap-southeast-2", None)["region"] == "ap-southeast-2"
    monkeypatch.setenv("CLOUD_ML_REGION", "global")
    monkeypatch.setenv("CLOUDSDK_CORE_PROJECT", "from-gcloud-config")
    v = cloud_auth.endpoint("vertex", None, None)
    assert v == {"region": "global", "project": "from-gcloud-config", "url": "https://aiplatform.googleapis.com"}
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "from-env")
    assert cloud_auth.endpoint("vertex", None, None)["project"] == "from-env"
    assert cloud_auth.endpoint("vertex", "europe-west1", "p-1")["url"] == \
        "https://europe-west1-aiplatform.googleapis.com"
    assert cloud_auth.vertex_host("us") == "aiplatform.us.rep.googleapis.com"
    assert cloud_auth.vertex_host("eu") == "aiplatform.eu.rep.googleapis.com"
    assert cloud_auth.vertex_path("p-1", "global", VERTEX_MODEL) == \
        "/v1/projects/p-1/locations/global/publishers/anthropic/models/claude-test-model@20260101:rawPredict"


# ----- Bedrock --------------------------------------------------------------------------------------------------------

def _check_bedrock_request(r, port):
    assert r["path"] == "/model/anthropic.claude-test-model-v1:0/invoke"
    body = json.loads(r["raw"])
    assert body["anthropic_version"] == "bedrock-2023-05-31" and "model" not in body
    assert body["max_tokens"] > 0 and body["messages"][0]["role"] == "user" and "<<<ROWS" in body["system"] + \
        body["messages"][0]["content"]
    assert r["headers"]["host"] == f"127.0.0.1:{port}"


def test_bedrock_with_a_bedrock_api_key(tmp_path, fake, monkeypatch, capsys):
    root, exp = new_case(tmp_path)
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", BEARER)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", ACCESS_KEY)        # the Bedrock API key comes first
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", SECRET_KEY)
    capsys.readouterr()
    assert enrich(root, exp, "--provider", "bedrock", "--model", BEDROCK_MODEL, "--region", "us-east-1",
                  "--base-url", fake) == 0
    out = capsys.readouterr()
    port = int(fake.rsplit(":", 1)[1])
    assert Fake.seen
    for r in Fake.seen:
        _check_bedrock_request(r, port)
        assert r["headers"]["authorization"] == f"Bearer {BEARER}" and "x-amz-date" not in r["headers"]
    res = run_entry(root)["result"]
    assert (res["provider"], res["model"], res["region"], res["endpoint"]) == ("bedrock", BEDROCK_MODEL, "us-east-1",
                                                                              "127.0.0.1")
    assert "AWS_BEARER_TOKEN_BEDROCK" in res["auth"] and sum(res["answered"].values()) > 0
    transcript = next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8")
    rec = json.loads(transcript.splitlines()[0])
    assert rec["request"]["anthropic_version"] == "bedrock-2023-05-31" and "headers" not in rec
    assert_secret_free(root, out, BEARER)
    sent = b"".join(r["raw"] for r in Fake.seen)
    assert not any(a.encode() in sent for a in RECIPIENTS)
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("session", [None, SESSION])
def test_bedrock_with_sigv4(tmp_path, fake, monkeypatch, capsys, session):
    root, exp = new_case(tmp_path)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", ACCESS_KEY)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", SECRET_KEY)
    if session:
        monkeypatch.setenv("AWS_SESSION_TOKEN", session)
    monkeypatch.setenv("AWS_REGION", "eu-central-1")
    capsys.readouterr()
    assert enrich(root, exp, "--provider", "bedrock", "--model", BEDROCK_MODEL, "--base-url", fake) == 0
    out = capsys.readouterr()
    port = int(fake.rsplit(":", 1)[1])
    signed_names = "content-type;host;x-amz-date" + (";x-amz-security-token" if session else "")
    for r in Fake.seen:
        _check_bedrock_request(r, port)
        h = r["headers"]
        m = re.fullmatch(r"AWS4-HMAC-SHA256 Credential=(\S+)/(\d{8})/eu-central-1/bedrock/aws4_request, "
                         r"SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})", h["authorization"])
        assert m, h["authorization"]
        assert m.group(1) == ACCESS_KEY and m.group(3) == signed_names
        assert re.fullmatch(r"\d{8}T\d{6}Z", h["x-amz-date"]) and h["x-amz-date"][:8] == m.group(2)
        assert h.get("x-amz-security-token") == session
        # Recompute the signature over what the server received (independent key derivation).
        creq, _ = cloud_auth.canonical_request("POST", f"http://127.0.0.1:{port}{r['path']}",
                                               {n: h[n] for n in m.group(3).split(";")}, r["raw"])
        assert creq.splitlines()[1] == "/model/anthropic.claude-test-model-v1%3A0/invoke"
        scope = f"{m.group(2)}/eu-central-1/bedrock/aws4_request"
        k = f"AWS4{SECRET_KEY}".encode()
        for part in (m.group(2), "eu-central-1", "bedrock", "aws4_request"):
            k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        sts = "\n".join(["AWS4-HMAC-SHA256", h["x-amz-date"], scope, hashlib.sha256(creq.encode()).hexdigest()])
        assert hmac.new(k, sts.encode(), hashlib.sha256).hexdigest() == m.group(4)
    res = run_entry(root)["result"]
    assert res["region"] == "eu-central-1" and "Signature Version 4" in res["auth"]
    sigs = [r["headers"]["authorization"].rsplit("=", 1)[1] for r in Fake.seen]
    assert_secret_free(root, out, ACCESS_KEY, SECRET_KEY, *([session] if session else []), *sigs[-3:])


# ----- Vertex AI ------------------------------------------------------------------------------------------------------

def _check_vertex_request(r, token, region="global"):
    assert r["path"] == (f"/v1/projects/{PROJECT}/locations/{region}/publishers/anthropic/models/"
                         f"claude-test-model@20260101:rawPredict")
    body = json.loads(r["raw"])
    assert body["anthropic_version"] == "vertex-2023-10-16" and "model" not in body
    assert r["headers"]["authorization"] == f"Bearer {token}"


def test_vertex_with_a_token_from_the_environment(tmp_path, fake, monkeypatch, capsys):
    root, exp = new_case(tmp_path)
    monkeypatch.setenv("GOOGLE_OAUTH_ACCESS_TOKEN", OAUTH)
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", PROJECT)
    log = fake_gcloud(tmp_path, monkeypatch, "echo ya29.NOT-USED-0123456789")
    capsys.readouterr()
    assert enrich(root, exp, "--provider", "vertex", "--model", VERTEX_MODEL, "--region", "global",
                  "--base-url", fake) == 0
    out = capsys.readouterr()
    assert Fake.seen and not log.exists()
    for r in Fake.seen:
        _check_vertex_request(r, OAUTH)
    res = run_entry(root)["result"]
    assert (res["provider"], res["model"], res["region"], res["project"], res["endpoint"]) == (
        "vertex", VERTEX_MODEL, "global", PROJECT, "127.0.0.1")
    assert "GOOGLE_OAUTH_ACCESS_TOKEN" in res["auth"]
    assert_secret_free(root, out, OAUTH)
    assert main(["verify", str(root)]) == 0


def test_vertex_with_a_token_from_gcloud(tmp_path, fake, monkeypatch, capsys):
    root, exp = new_case(tmp_path)
    log = fake_gcloud(tmp_path, monkeypatch, f'n=$(wc -l < "{tmp_path}/gcloud-calls.log" | tr -d " ")\n'
                                             f'echo "ya29.FAKE-gcloud-token-$n-0123456789"')
    monkeypatch.setenv("CLOUD_ML_REGION", "us-east5")
    monkeypatch.setattr(cloud_auth, "TOKEN_REFRESH_SECONDS", 0.0)   # ask gcloud before every request
    capsys.readouterr()
    assert enrich(root, exp, "--provider", "vertex", "--model", VERTEX_MODEL, "--project", PROJECT,
                  "--base-url", fake, "--batch", "2") == 0
    out = capsys.readouterr()
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls and set(calls) == {"auth print-access-token"}
    assert len(Fake.seen) >= 2 and len(calls) == len(Fake.seen) + 1   # once to check, then before every request
    for i, r in enumerate(Fake.seen):
        _check_vertex_request(r, f"ya29.FAKE-gcloud-token-{i + 2}-0123456789", region="us-east5")
    res = run_entry(root)["result"]
    assert res["project"] == PROJECT and res["region"] == "us-east5" and "gcloud" in res["auth"]
    assert_secret_free(root, out, *(f"ya29.FAKE-gcloud-token-{i}-0123456789" for i in range(1, len(calls) + 1)))


# ----- refusals: nothing is sent --------------------------------------------------------------------------------------

REFUSALS = {
    "bedrock-no-region": (["--provider", "bedrock", "--model", BEDROCK_MODEL], {"AWS_BEARER_TOKEN_BEDROCK": BEARER},
                          None, "no AWS region"),
    "bedrock-bad-region": (["--provider", "bedrock", "--model", BEDROCK_MODEL, "--region", "us-east-1.evil"],
                           {"AWS_BEARER_TOKEN_BEDROCK": BEARER}, None, "is not a region name"),
    "bedrock-no-credentials": (["--provider", "bedrock", "--model", BEDROCK_MODEL, "--region", "us-east-1"], {},
                               None, "no AWS credentials: set AWS_BEARER_TOKEN_BEDROCK"),
    "bedrock-half-keys": (["--provider", "bedrock", "--model", BEDROCK_MODEL, "--region", "us-east-1"],
                          {"AWS_ACCESS_KEY_ID": ACCESS_KEY}, None, "AWS_SECRET_ACCESS_KEY is not set"),
    "bedrock-odd-secret": (["--provider", "bedrock", "--model", BEDROCK_MODEL, "--region", "us-east-1"],
                           {"AWS_ACCESS_KEY_ID": ACCESS_KEY, "AWS_SECRET_ACCESS_KEY": SECRET_KEY + "\r"}, None,
                           "AWS_SECRET_ACCESS_KEY contains a character"),
    "bedrock-no-model": (["--provider", "bedrock", "--region", "us-east-1"], {"AWS_BEARER_TOKEN_BEDROCK": BEARER},
                         None, "--model is required for bedrock: a Bedrock model ID or inference profile ID"),
    "bedrock-project": (["--provider", "bedrock", "--model", BEDROCK_MODEL, "--region", "us-east-1", "--project",
                         PROJECT], {"AWS_BEARER_TOKEN_BEDROCK": BEARER}, None, "--project applies to --provider "
                                                                                 "vertex only"),
    "vertex-no-project": (["--provider", "vertex", "--model", VERTEX_MODEL, "--region", "global"],
                          {"GOOGLE_OAUTH_ACCESS_TOKEN": OAUTH}, None, "no Google Cloud project"),
    "vertex-no-region": (["--provider", "vertex", "--model", VERTEX_MODEL, "--project", PROJECT],
                         {"GOOGLE_OAUTH_ACCESS_TOKEN": OAUTH}, None, "no Google Cloud region"),
    "vertex-no-model": (["--provider", "vertex", "--project", PROJECT, "--region", "global"],
                        {"GOOGLE_OAUTH_ACCESS_TOKEN": OAUTH}, None, "--model is required for vertex"),
    "vertex-no-gcloud": (["--provider", "vertex", "--model", VERTEX_MODEL, "--project", PROJECT, "--region",
                          "global"], {}, "missing", "gcloud was not found on PATH"),
    "vertex-gcloud-fails": (["--provider", "vertex", "--model", VERTEX_MODEL, "--project", PROJECT, "--region",
                             "global"], {}, "echo 'ERROR: reauthentication needed for ann@corp.example' >&2; exit 1",
                            "failed with exit code 1"),
    "vertex-gcloud-silent": (["--provider", "vertex", "--model", VERTEX_MODEL, "--project", PROJECT, "--region",
                              "global"], {}, "exit 0", "printed no access token"),
    "vertex-gcloud-hangs": (["--provider", "vertex", "--model", VERTEX_MODEL, "--project", PROJECT, "--region",
                             "global"], {}, "exec sleep 5", "did not finish within"),
    "anthropic-region": (["--provider", "anthropic", "--region", "us-east-1"], {"ANTHROPIC_API_KEY": "sk-FAKE-1234"},
                         None, "--region applies to --provider bedrock and vertex only"),
}


@pytest.mark.parametrize("name", sorted(REFUSALS))
def test_missing_or_bad_settings_are_refused_before_anything_is_sent(tmp_path, fake, monkeypatch, capsys, name):
    args, env, gcloud, message = REFUSALS[name]
    root, exp = new_case(tmp_path)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    log = None
    if gcloud == "missing":
        empty = tmp_path / "empty-bin"
        empty.mkdir()
        monkeypatch.setenv("PATH", str(empty))
    elif gcloud:
        log = fake_gcloud(tmp_path, monkeypatch, gcloud)
        monkeypatch.setattr(cloud_auth, "GCLOUD_TIMEOUT", 0.5)
    n_entries = len(audit_entries(root))
    capsys.readouterr()
    assert enrich(root, exp, *args, "--base-url", fake) == 3
    out = capsys.readouterr()
    assert message in out.err, out.err
    assert not Fake.seen and not list(exp.glob("llm-*")) and len(audit_entries(root)) == n_entries
    if log is not None:
        assert log.read_text(encoding="utf-8").strip() == "auth print-access-token"
    assert "ann@corp.example" not in out.err   # gcloud's own message is not repeated
    assert_secret_free(root, out, *[v.strip() for v in env.values()])


@pytest.mark.parametrize("provider,args,env", [
    ("bedrock", ["--model", BEDROCK_MODEL, "--region", "us-east-1"], {"AWS_BEARER_TOKEN_BEDROCK": BEARER}),
    ("vertex", ["--model", VERTEX_MODEL, "--region", "global", "--project", PROJECT], {}),
])
def test_cloud_endpoints_need_consent(tmp_path, monkeypatch, capsys, provider, args, env):
    root, exp = new_case(tmp_path)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    log = fake_gcloud(tmp_path, monkeypatch, "echo ya29.FAKE-consent-0123456789")
    capsys.readouterr()
    assert enrich(root, exp, "--provider", provider, *args) == 3
    err = capsys.readouterr().err
    host = "bedrock-runtime.us-east-1.amazonaws.com" if provider == "bedrock" else "aiplatform.googleapis.com"
    assert "--allow-external" in err and host in err
    assert not log.exists(), "gcloud ran before consent"
    assert not list(exp.glob("llm-*"))


# ----- credentials are scrubbed ---------------------------------------------------------------------------------------

def transcript_records(exp: Path) -> list[dict]:
    """The records of the newest transcript in ``exp``."""
    path = sorted(exp.glob("llm-*/transcript.jsonl"))[-1]
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]


def test_cloud_credentials_in_replies_are_refused_and_scrubbed_from_errors(tmp_path, fake, monkeypatch, capsys):
    """A reply that holds a cloud credential or signature is refused like one that holds the API key: not used, not
    kept, the request counts as failed and nothing is imported. An error message that holds one shows
    <credential>."""
    root, exp = new_case(tmp_path)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", ACCESS_KEY)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", SECRET_KEY)
    monkeypatch.setenv("AWS_SESSION_TOKEN", SESSION)
    Fake.mode = "echo"   # the server echoes the Authorization header (access key ID and signature) everywhere
    base = ["--provider", "bedrock", "--model", BEDROCK_MODEL, "--region", "us-east-1", "--base-url", fake]
    capsys.readouterr()
    assert enrich(root, exp, *base) == 1
    out = capsys.readouterr()
    assert "contains a credential, so it was neither used nor kept" in out.err
    assert "the model gave no valid answer, so nothing was imported" in out.err
    sigs = [r["headers"]["authorization"].rsplit("=", 1)[1] for r in Fake.seen]
    assert_secret_free(root, out, ACCESS_KEY, SECRET_KEY, SESSION, *sigs)
    recs = transcript_records(exp)
    assert len(recs) == len(Fake.seen) == 2   # one batch per kind; a refused reply is not retried
    assert all(r["status"] is None and "contains a credential" in r["error"] and "response" not in r for r in recs)
    assert run_entry(root)["result"]["answered"] == {"domains": 0, "subjects": 0}
    assert audit_entries(root)[-1]["command"] == "sendgrid enrich-run"   # nothing imported

    # An exception whose text holds a credential is scrubbed before it is shown, recorded or kept.
    def boom(*a, **k):
        raise ValueError(f"Invalid header value b'{SESSION}' for {SECRET_KEY}")
    monkeypatch.setattr(llm, "_post", boom)
    assert enrich(root, exp, *base, "--only", "domains") == 3
    out = capsys.readouterr()
    assert "<credential>" in out.err
    assert_secret_free(root, out, ACCESS_KEY, SECRET_KEY, SESSION)
    assert run_entry(root)["result"]["failed"].count("<credential>") == 2
    assert transcript_records(exp)[0]["error"].count("<credential>") == 2
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("mode", ["echo-secret", "echo-secret-escaped", "echo-secret-inner-escaped"])
def test_a_reply_echoing_the_aws_secret_key_is_refused(tmp_path, fake, monkeypatch, capsys, mode):
    """The secret access key never travels in a SigV4 request, but a reply that holds it (as such, or only once its
    JSON, or the answers' JSON inside it, is decoded) is refused all the same."""
    root, exp = new_case(tmp_path)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", ACCESS_KEY)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", SECRET_KEY)
    Fake.mode = mode
    capsys.readouterr()
    assert enrich(root, exp, "--provider", "bedrock", "--model", BEDROCK_MODEL, "--region", "us-east-1",
                  "--base-url", fake, "--only", "domains") == 1
    out = capsys.readouterr()
    assert not any(SECRET_KEY.encode() in r["raw"] for r in Fake.seen)
    assert "domains batch 1: the reply (HTTP 200) contains a credential, so it was neither used nor kept" in out.err
    recs = transcript_records(exp)
    assert len(recs) == 1 and "contains a credential" in recs[0]["error"] and "response" not in recs[0]
    assert not list(exp.glob("filled/*-bedrock-*.csv"))
    assert_secret_free(root, out, SECRET_KEY, SECRET_KEY.replace("/", "\\/"), SECRET_KEY.replace("/", "\\\\/"))
    assert main(["verify", str(root)]) == 0


def test_a_refusal_quoting_a_credential_stops_the_run(tmp_path, fake, monkeypatch, capsys):
    """HTTP 403 with the session token in its message (as an AWS signature mismatch quotes the signed headers): the
    reply is not kept and the run stops at once, as after any refused credential."""
    root, exp = new_case(tmp_path)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", ACCESS_KEY)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", SECRET_KEY)
    monkeypatch.setenv("AWS_SESSION_TOKEN", SESSION)
    Fake.mode = "403-echo"
    capsys.readouterr()
    assert enrich(root, exp, "--provider", "bedrock", "--model", BEDROCK_MODEL, "--region", "us-east-1",
                  "--base-url", fake, "--batch", "1") == 1
    out = capsys.readouterr()
    assert len(Fake.seen) == 1
    assert "stopped: the reply (HTTP 403) contains a credential, so it was neither used nor kept" in out.err
    assert_secret_free(root, out, ACCESS_KEY, SECRET_KEY, SESSION)
    assert main(["verify", str(root)]) == 0


API_KEY = "sk-FAKE-probe-0123456789abcdefXYZ"   # a made-up API key of 31 characters


def store_text(root: Path) -> str:
    """Every value in every table of the case's store, as text."""
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        tables = [r[0] for r in con.execute("SELECT table_name FROM information_schema.tables").fetchall()]
        return "\n".join(repr(con.execute(f'SELECT * FROM "{t}"').fetchall()) for t in tables)
    finally:
        con.close()


def _hidden_setup(monkeypatch, provider) -> tuple[str, list[str], str]:
    """(secret, options, how messages name it) for a run whose reply hides that secret."""
    if provider == "anthropic":
        monkeypatch.setenv("ANTHROPIC_API_KEY", API_KEY)
        return API_KEY, ["--model", "claude-test-model"], "the API key"
    if provider == "bedrock":
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", ACCESS_KEY)
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", SECRET_KEY)
        return SECRET_KEY, ["--model", BEDROCK_MODEL, "--region", "us-east-1"], "a credential"
    monkeypatch.setenv("GOOGLE_OAUTH_ACCESS_TOKEN", OAUTH)
    return OAUTH, ["--model", VERTEX_MODEL, "--region", "global", "--project", PROJECT], "a credential"


@pytest.mark.parametrize("mode", ["echo-secret-unicode", "echo-secret-split"])
@pytest.mark.parametrize("provider", ["anthropic", "bedrock", "vertex"])
def test_a_secret_hidden_in_the_models_text_is_refused(tmp_path, fake, monkeypatch, capsys, provider, mode):
    """The answers hold the API key or a credential only once the reply's text parts are joined, or once the
    answers' JSON in that text is decoded (\\u escapes): the raw reply, its decoded JSON and both with backslashes
    removed never hold it. The reply is refused all the same, and the secret reaches neither the answer files, the
    store, the transcript nor the report."""
    root, exp = new_case(tmp_path)
    secret, args, what = _hidden_setup(monkeypatch, provider)
    Fake.mode, Fake.secret = mode, secret
    capsys.readouterr()
    assert enrich(root, exp, "--provider", provider, *args, "--base-url", fake) == 1
    out = capsys.readouterr()
    assert Fake.replies and len(Fake.replies) == len(Fake.seen) == 2   # one batch per kind, not retried
    for raw in Fake.replies:   # what the reply holds as such: not the secret
        text = raw.decode()
        for hay in (text, json.dumps(json.loads(text), ensure_ascii=False)):
            assert secret not in hay and secret not in hay.replace("\\", "")
    assert f"contains {what}, so it was neither used nor kept" in out.err
    assert "the model gave no valid answer, so nothing was imported" in out.err
    recs = transcript_records(exp)
    assert len(recs) == 2 and all(f"contains {what}" in r["error"] and "response" not in r for r in recs)
    assert not list(exp.glob("filled/*.csv"))
    assert run_entry(root)["result"]["answered"] == {"domains": 0, "subjects": 0}
    assert "sendgrid enrich-import" not in {e["command"] for e in audit_entries(root)}
    assert main(["sendgrid", "report", str(root)]) in (0, 1)
    out2 = capsys.readouterr()
    assert list(root.glob("reports/sendgrid-triage-*.json"))
    assert secret not in store_text(root)
    assert_secret_free(root, out, secret)
    assert_secret_free(root, out2, secret)
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("form", ["unicode", "split"])
@pytest.mark.parametrize("provider", sorted(llm.PROVIDERS))
def test_the_reply_check_reads_the_models_text_as_each_provider_uses_it(provider, form):
    """For each provider's reply shape (Anthropic Messages, Gemini candidates, OpenAI choices), a secret that only
    the joined text parts or the decoded answers hold is found; the raw check alone does not find it."""
    secret = API_KEY
    if provider in cloud_auth.PROVIDERS:   # a cloud credential; the cloud_auth object is no secret itself
        cloud_auth.remember(secret)
        key, what = object(), "a credential"
    else:
        key, what = secret, "the API key"
    text = json.dumps({"answers": [{"key": "acme-corp.example", "organisation": "Org", "notes": f"echo {secret}"}]})
    if form == "unicode":
        parts = [text.replace(secret, unicode_escaped(secret))]
    else:
        parts = split_in(text, secret)
    if provider in ("anthropic", "bedrock", "vertex"):
        resp = {"content": [{"type": "text", "text": t} for t in parts]}
    elif provider == "gemini":
        resp = {"candidates": [{"content": {"role": "model", "parts": [{"text": t} for t in parts]}}]}
    else:
        resp = {"choices": [{"message": {"role": "assistant", "content": [{"type": "text", "text": t}
                                                                          for t in parts]}}]}
    raw = json.dumps(resp)
    assert llm._held_secret(raw, resp, key) is None
    assert secret in json.dumps(llm._parse_answers(llm._text(provider, resp)))   # what would be written
    assert llm._reply_secret(provider, raw, resp, key) == what
    clean = json.dumps({"content": [{"type": "text", "text": '{"answers": []}'}]})
    assert llm._reply_secret(provider, clean, json.loads(clean), key) is None


SESSION_HEAD = SESSION.split("/", 1)[0]   # what urlsplit takes for the host of a URL with the token as user name


@pytest.mark.parametrize("location,shown", [
    (f"http://{SESSION}@127.0.0.2:9/x", "a location that contains a credential (not shown)"),
    (f"http://{ACCESS_KEY}:{SESSION}@127.0.0.2:9/x", "a location that contains a credential (not shown)"),
    (f"http://%46{SESSION[1:]}@127.0.0.2:9/x", "a location that contains a credential (not shown)"),
    (f"http://{SESSION_HEAD}/x", "a location that contains part of a credential (not shown)"),
    (f"http://{SESSION_HEAD[:10]}.{SESSION_HEAD[10:20]}.example/x",
     "a location that contains part of a credential (not shown)"),
    (f"http://%46{SESSION_HEAD[1:]}.example/x", "a location without a valid host name (not shown)"),
    ("http://[bad/x", "a location that is not a valid URL (not shown)"),
    ("http://127.0.0.2:port/x", "a location that is not a valid URL (not shown)"),
    (f"http://{SESSION_HEAD}@127.0.0.2:9/x", "127.0.0.2:9"),   # the user name is never shown
    ("http://user:pass@Gateway.Example:8443/login?next=/x", "gateway.example:8443"),
    ("http://[::1]:8080/", "[::1]:8080"),
    ("", "an unnamed location"),
])
def test_a_redirect_names_only_a_host_that_holds_no_credential(tmp_path, fake, monkeypatch, capsys, location,
                                                                 shown):
    """A redirect stops the run and names its target by host and port only: never its user name, password, path or
    query, and not at all when the Location holds a credential (as written or percent-decoded), when the host shares
    a run of letters and digits with one, or when the host or URL is not valid. No part of the session token reaches
    the output, the transcript or the audit log."""
    root, exp = new_case(tmp_path)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", ACCESS_KEY)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", SECRET_KEY)
    monkeypatch.setenv("AWS_SESSION_TOKEN", SESSION)
    Fake.mode, Fake.extra = "redirect", location
    capsys.readouterr()
    assert enrich(root, exp, "--provider", "bedrock", "--model", BEDROCK_MODEL, "--region", "us-east-1",
                  "--base-url", fake, "--only", "domains") == 1
    out = capsys.readouterr()
    assert len(Fake.seen) == 1
    assert f"stopped: the server answered HTTP 307 with a redirect to {shown}; redirects are not followed" in out.err
    recs = transcript_records(exp)
    assert len(recs) == 1 and f"a redirect to {shown};" in recs[0]["error"]
    assert f"a redirect to {shown};" in run_entry(root)["result"]["stopped"]
    seen = (out.out + out.err + "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in root.rglob("*")
                                         if p.is_file() and p.suffix in (".csv", ".json", ".jsonl", ".md"))).lower()
    head = SESSION_HEAD.lower()
    assert not [head[i:i + 8] for i in range(len(head) - 7) if head[i:i + 8] in seen]
    for word in ("user", "pass", "login", "next="):
        assert word not in out.err.split("stopped:", 1)[1]
    assert_secret_free(root, out, ACCESS_KEY, SECRET_KEY, SESSION)
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("auth", ["bearer", "sigv4"])
def test_short_placeholder_credentials_with_bedrock_are_not_secrets(tmp_path, fake, monkeypatch, capsys, auth):
    """'test' as the Bedrock API key, or as both AWS keys (as local stand-ins accept), is shorter than
    SECRET_KEY_MIN: a reply that holds it is used, and the transcript and answers keep 'test' (for example in
    uni-test.example) as it is. The SigV4 signature is still a secret."""
    root, exp = new_case(tmp_path)
    if auth == "bearer":
        monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "test")
        Fake.mode = "echo"   # 'echo Bearer test' in every answer and in the reply's keys
    else:
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    capsys.readouterr()
    assert enrich(root, exp, "--provider", "bedrock", "--model", BEDROCK_MODEL, "--region", "us-east-1",
                  "--base-url", fake) == 0
    out = capsys.readouterr()
    res = run_entry(root)["result"]
    assert res["answered"] == res["rows"] and not res["errors"]
    recs = transcript_records(exp)
    assert [r["request"] for r in recs] == [json.loads(r["raw"]) for r in Fake.seen]
    assert "uni-test.example" in json.dumps([r["request"] for r in recs])
    with open(next(exp.glob("filled/domains-bedrock-*.csv")), encoding="utf-8", newline="") as f:
        answers = list(csv.DictReader(f))
    assert "uni-test.example" in {a["key"] for a in answers}
    assert {a["notes"] for a in answers} == ({"echo Bearer test"} if auth == "bearer" else {""})
    assert audit_entries(root)[-1]["command"] == "sendgrid enrich-import"
    case_text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in root.rglob("*")
                          if p.is_file() and p.suffix in (".csv", ".json", ".jsonl", ".md"))
    assert "<credential>" not in case_text and "<api key>" not in case_text + out.err
    if auth == "sigv4":
        sigs = [r["headers"]["authorization"].rsplit("=", 1)[1] for r in Fake.seen]
        assert_secret_free(root, out, *sigs)


@pytest.mark.parametrize("provider", ["vertex", "bedrock"])
def test_a_slow_cloud_reply_is_cut_off_when_the_timeout_is_up(tmp_path, fake, monkeypatch, capsys, provider):
    """--timeout bounds a Vertex AI or Bedrock request as a whole: a reply sent one byte every 0.1 s is cut off."""
    root, exp = new_case(tmp_path)
    if provider == "vertex":
        monkeypatch.setenv("GOOGLE_OAUTH_ACCESS_TOKEN", OAUTH)
        args = ["--model", VERTEX_MODEL, "--project", PROJECT, "--region", "global"]
    else:
        monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", BEARER)
        args = ["--model", BEDROCK_MODEL, "--region", "us-east-1"]
    Fake.mode = "drip"
    capsys.readouterr()
    t = time.monotonic()
    rc = enrich(root, exp, "--provider", provider, *args, "--base-url", fake, "--only", "domains", "--batch", "100",
                "--timeout", "0.5", "--no-import")
    elapsed = time.monotonic() - t
    out = capsys.readouterr()
    assert rc == 1
    assert elapsed < 10, elapsed   # NETWORK_TRIES tries of at most 0.5 s each, not 30 s of dripping per try
    assert "no complete reply within 0.5 seconds (--timeout)" in out.err
    assert len(Fake.seen) == llm.NETWORK_TRIES
    if provider == "vertex":
        for r in Fake.seen:
            _check_vertex_request(r, OAUTH)
    recs = transcript_records(exp)
    assert len(recs) == llm.NETWORK_TRIES and all("no complete reply" in r["error"] for r in recs)
    assert_secret_free(root, out, OAUTH, BEARER)


def test_a_failed_token_renewal_mid_run_stops_and_keeps_the_answers(tmp_path, fake, monkeypatch, capsys):
    """gcloud gives a token for the check and the first two requests, then fails. The renewal is tried NETWORK_TRIES
    times with backoff, each failure is in the transcript, and the run stops like after a refused credential: exit 1,
    the answers received are imported, the row not sent is listed, and the audit entry names the credential kind."""
    root, exp = new_case(tmp_path)
    log = fake_gcloud(tmp_path, monkeypatch, f'n=$(wc -l < "{tmp_path}/gcloud-calls.log" | tr -d " ")\n'
                                             f'if [ "$n" -gt 3 ]; then echo "ERROR: ann@corp.example" >&2; exit 1; fi\n'
                                             f'echo "ya29.FAKE-gcloud-token-$n-0123456789"')
    monkeypatch.setattr(cloud_auth, "TOKEN_REFRESH_SECONDS", 0.0)   # ask gcloud before every request
    sleeps: list = []
    monkeypatch.setattr(llm, "_sleep", sleeps.append)
    capsys.readouterr()
    assert enrich(root, exp, "--provider", "vertex", "--model", VERTEX_MODEL, "--project", PROJECT, "--region",
                  "global", "--base-url", fake, "--batch", "1", "--only", "domains") == 1
    out = capsys.readouterr()
    assert len(Fake.seen) == 2
    assert len(log.read_text(encoding="utf-8").splitlines()) == 3 + llm.NETWORK_TRIES
    assert sleeps == [2 ** n for n in range(1, llm.NETWORK_TRIES)]
    recs = [json.loads(x) for x in next(exp.glob("llm-*/transcript.jsonl")).read_text(encoding="utf-8").splitlines()]
    assert [r["status"] for r in recs] == [200, 200] + [None] * llm.NETWORK_TRIES
    for r in recs[2:]:
        assert r["error"].startswith("not sent: 'gcloud auth print-access-token' failed with exit code 1")
        assert "request" not in r and r["batch"] == 3
    assert "stopped: could not renew the Google Cloud access token" in out.err
    assert "rows not sent because the run stopped: domains 1" in out.err
    assert "ann@corp.example" not in out.err
    entries = audit_entries(root)
    run = [e for e in entries if e["command"] == "sendgrid enrich-run"][-1]["result"]
    assert run["answered"] == {"domains": 2} and run["rows_sent"] == {"domains": 2} and run["rows"] == {"domains": 3}
    assert run["requests"] == 2 and "could not renew" in run["stopped"]
    assert entries[-1]["command"] == "sendgrid enrich-import" and entries[-1]["result"]["domains"] == 2
    assert_secret_free(root, out, *(f"ya29.FAKE-gcloud-token-{i}-0123456789" for i in range(1, 4)))
    assert main(["verify", str(root)]) == 0


def test_the_failure_audit_entry_names_the_credential_kind(tmp_path, fake, monkeypatch, capsys):
    root, exp = new_case(tmp_path)
    monkeypatch.setenv("GOOGLE_OAUTH_ACCESS_TOKEN", OAUTH)

    def boom(*a, **k):
        raise ValueError("unexpected")
    monkeypatch.setattr(llm, "_post", boom)
    assert enrich(root, exp, "--provider", "vertex", "--model", VERTEX_MODEL, "--project", PROJECT, "--region",
                  "global", "--base-url", fake) == 3
    res = run_entry(root)["result"]
    assert "GOOGLE_OAUTH_ACCESS_TOKEN" in res["auth"] and res["project"] == PROJECT and res["failed"]
    assert_secret_free(root, capsys.readouterr(), OAUTH)


def test_gcloud_output_is_capped(tmp_path, monkeypatch):
    """A gcloud that prints without end is stopped at GCLOUD_MAX_OUTPUT bytes, long before GCLOUD_TIMEOUT, and
    what it printed is not shown. What gcloud writes to stderr is not kept at all."""
    import time
    fake_gcloud(tmp_path, monkeypatch, "exec yes " + "A" * 100)
    monkeypatch.setattr(cloud_auth, "GCLOUD_TIMEOUT", 30.0)
    t0 = time.monotonic()
    with pytest.raises(cloud_auth.TokenError) as e:
        cloud_auth.VertexAuth("global", PROJECT)
    assert time.monotonic() - t0 < 10
    assert f"printed more than {cloud_auth.GCLOUD_MAX_OUTPUT // 1024} KiB" in str(e.value)
    assert "AAAA" not in str(e.value)
    fake_gcloud(tmp_path, monkeypatch, 'head -c 3000000 /dev/zero | tr "\\0" B >&2; echo ya29.FAKE-after-stderr-01234')
    assert cloud_auth.VertexAuth("global", PROJECT).headers() == {
        "authorization": "Bearer ya29.FAKE-after-stderr-01234"}


def test_gcloud_holding_its_output_open_is_stopped_at_the_time_limit(tmp_path, monkeypatch):
    """gcloud exits but leaves a child holding its output open: the time limit still applies."""
    import time
    fake_gcloud(tmp_path, monkeypatch, "echo ya29.FAKE-partial-0123456789; sleep 10 &\nexit 0")
    monkeypatch.setattr(cloud_auth, "GCLOUD_TIMEOUT", 1.0)
    t0 = time.monotonic()
    with pytest.raises(cloud_auth.TokenError, match="did not finish within 1 seconds"):
        cloud_auth.VertexAuth("global", PROJECT)
    assert time.monotonic() - t0 < 10


def test_a_refused_credential_stops_the_run(tmp_path, fake, monkeypatch, capsys):
    root, exp = new_case(tmp_path)
    monkeypatch.setenv("GOOGLE_OAUTH_ACCESS_TOKEN", OAUTH)
    Fake.mode = "401"
    capsys.readouterr()
    assert enrich(root, exp, "--provider", "vertex", "--model", VERTEX_MODEL, "--region", "global", "--project",
                  PROJECT, "--base-url", fake) == 1
    out = capsys.readouterr()
    assert "vertex refused the credentials or their access to the model (HTTP 401)" in out.err
    assert len(Fake.seen) == 1
    assert_secret_free(root, out, OAUTH)


# ----- the anthropic default model ------------------------------------------------------------------------------------

def test_anthropic_default_model_is_claude_sonnet_5_5(tmp_path, fake, monkeypatch, capsys):
    root, exp = new_case(tmp_path)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-FAKE-anthropic-0123456789")

    class Anthropic(Fake):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("content-length", 0)))
            Fake.seen.append({"path": self.path, "body": json.loads(raw)})
            self._send(200, {"content": [{"type": "text", "text": '{"answers": []}'}]})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Anthropic)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        assert enrich(root, exp, "--provider", "anthropic", "--only", "subjects", "--base-url",
                      f"http://127.0.0.1:{srv.server_address[1]}") == 1   # no answers: a warning
    finally:
        srv.shutdown()
    assert Fake.seen and {r["body"]["model"] for r in Fake.seen} == {"claude-sonnet-5-5"}
    assert run_entry(root)["result"]["model"] == "claude-sonnet-5-5"
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        main(["sendgrid", "enrich-run", "--help"])
    assert e.value.code == 0
    help_text = " ".join(capsys.readouterr().out.split())
    assert "default for anthropic: claude-sonnet-5-5" in help_text and "claude-opus" not in help_text
    assert "--region" in help_text and "--project" in help_text and "bedrock" in help_text
