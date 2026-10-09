"""Tests for the SendGrid targeting analysis, the restricted recipient export and model-assisted enrichment.

All inputs are SYNTHETIC CSVs built inline below in the documented Email Activity column order; none is a capture of
real SendGrid output. Model answers come from a fake HTTP server in this file, not from a real model.
"""

import csv
import json
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.knowledge import lang  # noqa: E402

HEADER = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "credential_id", "subject", "from",
          "email", "asm_group_id", "template_id", "originating_ip", "reason", "outbound_ip", "outbound_ip_type", "mx",
          "attempt", "url"]
T0 = 1759795200  # 2025-10-07T00:00:00Z
OK = (0, 1)


def ev(ts, n, event, email, subject, sender="billing@brand.example", mx="", url="", ip="203.0.113.9"):
    """One SYNTHETIC activity row."""
    return [str(ts), f"r{n // 10:05d}.f{n:06d}.0", event, "", f"r{n // 10:05d}", "", subject, sender, email, "", "",
            ip if event == "processed" else "", "", "", "", mx, "", url]


def write_csv(path: Path, rows, header=HEADER):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    return path


RECIPIENTS = [
    ("anna@gmail.com", "gmail-smtp-in.l.google.com"),
    ("bob@gmx.de", "mx00.gmx.net"),
    ("john.smith@acme-corp.example", "acmecorp-example.mail.protection.outlook.com"),
    ("jane@acme-corp.example", "acmecorp-example.mail.protection.outlook.com"),
    ("carl@beta-industries.example", "mx1.beta.pphosted.com"),
    ("dora@uni-test.ac.uk", "mx.uni-test.ac.uk"),
    ("eve@finanzas.gob.es", "mx.finanzas.gob.es"),
    ("fred@agency.gov", "agency-gov.mail.protection.outlook.com"),
]


def campaign_rows():
    rows, n = [], 0
    for email, mx in RECIPIENTS:
        local, dom = email.split("@")
        org = "acme" if dom.startswith("acme-") else dom.split(".")[0]  # also the hyphen prefix of a label
        subjects = [
            ("rechnung@zahlung.example", f"Ihre Rechnung Nr. {1000 + n} ist bereit"),
            (f"it@{dom}", f"{org.upper()} IT: Ihr Postfach ist voll"),
            ("support@helpdesk.example", f"Password expiry notice for {email}"),
            ("info@shop.example", "お支払い情報の更新のお願い"),
        ]
        for sender, subject in subjects:
            ts = T0 + n * 10
            rows.append(ev(ts, n, "processed", email, subject, sender))
            rows.append(ev(ts + 5, n, "delivered", email, subject, sender, mx=mx))
            if n % 3 == 0:
                rows.append(ev(ts + 60, n, "click", email, subject, sender, url="https://login.phish.example/a"))
            n += 1
    return rows


def new_case(tmp_path, rows, name="case", header=HEADER) -> Path:
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    src = write_csv(root / "evidence" / "activity.csv", rows, header)
    assert main(["intake", str(root), str(src), "--source", "sendgrid-activity-csv", "--filter", "key test"]) in OK
    return root


def report_json(root) -> tuple[dict, str]:
    assert main(["sendgrid", "report", str(root)]) in OK
    js = sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1]
    return json.loads(js.read_text(encoding="utf-8")), js.with_suffix(".md").read_text(encoding="utf-8")


# ----- offline analysis ------------------------------------------------------------------------------------------

def test_language_guess_and_scripts():
    assert lang.guess("Ihre Rechnung ist bereit")[0] == "de"
    assert lang.guess("Su cuenta ha sido suspendida")[0] == "es"
    assert lang.guess("お支払い情報の更新")[0] == "ja"
    assert lang.guess("Ваш аккаунт заблокирован")[0] == "ru"
    assert lang.guess("Ваш обліковий запис")[0] == "uk"
    assert lang.guess("OK")[0] == "und"
    assert lang.guess("")[0] == "und"
    assert lang.main_script("Привет") == "Cyrillic"
    assert lang.main_script("ＡＢＣ") == "Latin"


def test_targeting_domains_countries_campaigns(tmp_path):
    root = new_case(tmp_path, campaign_rows())
    js, md = report_json(root)
    tg = js["targeting"]
    types = {r["domain_type"]: r["recipients"] for r in tg["domain_types"]}
    assert types == {"consumer mailbox": 2, "organisation or other": 3, "education": 1, "government": 2}
    countries = {(r["country"], r["basis"]): r["recipients"] for r in tg["countries"]["top"]}
    assert countries[("Germany", "mailbox provider's country")] == 1
    assert countries[("United Kingdom", "country-code TLD")] == 1
    assert countries[("Spain", "country-code TLD")] == 1
    assert countries[("United States", "US-restricted TLD")] == 1
    assert countries[("(unknown)", "international mailbox provider")] == 1
    hosts = {r["mail_host"]: r["domains"] for r in tg["mail_hosts"]["top"]}
    assert hosts["Microsoft 365"] == 2 and hosts["Proofpoint"] == 1 and hosts["Google"] == 1
    orgs = {r["org_domain"]: r for r in tg["organisations"]["top"]}
    assert orgs["acme-corp.example"]["recipients"] == 2 and "gmail.com" not in orgs
    # Four campaigns: per-recipient subjects (number, organisation name, own address, own-domain sender) merge.
    camps = {r["template"]: r for r in tg["campaigns"]["top"]}
    assert len(camps) == 4, list(camps)
    assert camps["ihre rechnung nr. # ist bereit"]["processed"] == 8
    assert camps["ihre rechnung nr. # ist bereit"]["lang"] == "de"
    assert camps["<rcpt-org> it: ihr postfach ist voll"]["sender"] == "it@<rcpt-domain>"
    assert camps["<rcpt-org> it: ihr postfach ist voll"]["personalised_units"] == 8
    assert camps["password expiry notice for <email>"]["lang"] == "en"
    assert camps["お支払い情報の更新のお願い"]["lang"] == "ja"
    ids = sorted(r["campaign_id"] for r in tg["campaigns"]["top"])
    assert ids == ["C0001", "C0002", "C0003", "C0004"]
    pz = tg["trends"]["personalisation"]
    assert pz["sender_in_recipient_domain"] == 8 and pz["subject_has_address"] == 8
    assert {r["lang"] for r in tg["languages"]} >= {"de", "en", "ja"}
    assert "Targeting: who was sent to" in md and "[.]" in md
    # No recipient address anywhere in the shareable outputs.
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-*"))[-1]
    blobs = [md, json.dumps(js)] + [p.read_text(encoding="utf-8") for p in res.glob("*.csv")]
    for email, _ in RECIPIENTS:
        for b in blobs:
            assert email not in b
    for name in ("campaigns.csv", "organisations.csv", "countries.csv", "recipient_domains_classified.csv",
                 "campaign_hourly.csv", "locales.csv", "earliest_sends.csv"):
        assert (res / name).is_file()
    assert main(["verify", str(root)]) == 0


def test_targeting_without_email_or_event_columns(tmp_path):
    rows = [r[:8] + r[9:] for r in campaign_rows()]
    root = new_case(tmp_path, rows, header=[h for h in HEADER if h != "email"])
    js, md = report_json(root)
    assert js["targeting"]["evaluable"]["recipients"] is False
    assert "Not evaluable: the exports have no recipient (email) column." in md
    rows = [r[:2] + r[3:] for r in campaign_rows()]
    root = new_case(tmp_path, rows, name="noevent", header=[h for h in HEADER if h != "event"])
    js, _ = report_json(root)
    for r in js["targeting"]["domain_types"]:
        assert r["processed"] is None and r["delivered"] is None
    for r in js["targeting"]["campaigns"]["top"]:
        assert r["processed"] is None


# ----- restricted recipient export --------------------------------------------------------------------------------

def test_recipients_export_is_opt_in_restricted_and_audited(tmp_path, capsys):
    rows = campaign_rows() + [ev(T0 + 9999, 999, "processed", "=cmd|' /c calc'!a0@evil.example", "Hi")]
    root = new_case(tmp_path, rows)
    with pytest.raises(SystemExit) as e:
        main(["sendgrid", "recipients", str(root)])
    assert e.value.code == 2
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    out = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(out.parent).st_mode) == 0o700
    for p in out.iterdir():
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    with open(out / "recipients.csv", encoding="utf-8", newline="") as f:
        recs = {r["email"]: r for r in csv.DictReader(f)}
    assert len(recs) == len(RECIPIENTS) + 1
    assert recs["john.smith@acme-corp.example"]["campaigns"] == "4"
    assert recs["john.smith@acme-corp.example"]["domain_type"] == "organisation or other"
    assert "'=cmd|' /c calc'!a0@evil.example" in recs
    with open(out / "clicked.csv", encoding="utf-8", newline="") as f:
        clicked = list(csv.DictReader(f))
    assert clicked and all(r["link_domains"] == "login.phish.example" for r in clicked)
    with open(out / "campaign_recipients.csv", encoding="utf-8", newline="") as f:
        assert sum(1 for _ in csv.DictReader(f)) == len(RECIPIENTS) * 4 + 1
    log = (root / "logs" / "valkyrie-audit.jsonl").read_text(encoding="utf-8").splitlines()
    entry = json.loads(log[-1])
    assert entry["command"] == "sendgrid recipients"
    assert {Path(o["path"]).name for o in entry["outputs"]} >= {"recipients.csv", "clicked.csv"}
    assert main(["verify", str(root)]) == 0


# ----- enrichment: export, import, report -----------------------------------------------------------------------

def _export(root) -> Path:
    assert main(["sendgrid", "enrich-export", str(root)]) == 0
    return sorted((root / "analysis" / "valkyrie" / "enrichment").glob("export-*"))[-1]


def _read(path: Path) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def _write(path: Path, header, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


D_HEAD = ["key", "organisation", "description", "sector", "hq_country", "confidence", "notes"]
S_HEAD = ["key", "language", "translation_en", "intent", "impersonated_brand", "theme", "confidence", "notes"]


def test_enrichment_export_has_no_addresses_and_round_trips(tmp_path):
    root = new_case(tmp_path, campaign_rows())
    exp = _export(root)
    for p in exp.iterdir():
        if p.is_file():
            text = p.read_text(encoding="utf-8")
            for email, _ in RECIPIENTS:
                assert email not in text
    domains = _read(exp / "domains.csv")
    assert {r["key"] for r in domains} == {"acme-corp.example", "beta-industries.example", "uni-test.ac.uk",
                                           "finanzas.gob.es", "agency.gov"}
    subjects = _read(exp / "subjects.csv")
    assert len(subjects) == 4
    _write(exp / "filled" / "domains-01.csv", D_HEAD,
           [["acme-corp.example", "Acme Corp (fictional)", "Makes everything, \"quoted\".", "Manufacturing and "
             "industrial", "United States", "medium", ""]])
    de = next(r for r in subjects if r["template"].startswith("ihre rechnung"))
    _write(exp / "filled" / "subjects-01.csv", S_HEAD,
           [[de["key"], "German", "Your invoice no. # is ready", "Invoice or payment fraud", "", "unpaid invoice",
             "high", ""]])
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "test fixture"]) == 0
    js, md = report_json(root)
    en = js["targeting"]["enrichment"]
    assert en["domains"]["top"][0]["organisation"] == "Acme Corp (fictional)"
    assert en["domains"]["top"][0]["sector"] == "manufacturing and industrial"
    assert en["campaigns"]["top"][0]["translation_en"] == "Your invoice no. # is ready"
    assert en["coverage"]["campaigns_enriched"] == 1
    assert "model-generated, unverified" in md and "Acme Corp (fictional)" in md
    assert main(["verify", str(root)]) == 0


def test_enrichment_import_rejects_bad_answers_and_tampering(tmp_path, capsys):
    root = new_case(tmp_path, campaign_rows())
    exp = _export(root)
    _write(exp / "filled" / "domains-01.csv", D_HEAD,
           [["not-in-export.example", "X", "", "government", "", "high", ""],
            ["acme-corp.example", "Acme", "", "aerospace", "", "high", ""],
            ["beta-industries.example", "Beta", "", "technology", "", "", ""]])
    _write(exp / "filled" / "domains-02.csv", D_HEAD, [["uni-test.ac.uk", "U", "", "education", "", "high", ""],
                                                        ["uni-test.ac.uk", "U", "", "education", "", "high", ""]])
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "t"]) == 3
    err = capsys.readouterr().err
    assert "not in the export" in err and "not an allowed value" in err and "confidence is empty" in err
    assert "more than once" in err
    js, _ = report_json(root)
    assert js["targeting"]["enrichment"] is None
    # Questions edited after export are refused.
    for p in (exp / "filled").iterdir():
        p.unlink()
    _write(exp / "filled" / "domains-01.csv", D_HEAD, [["acme-corp.example", "Acme", "", "technology", "", "low",
                                                         ""]])
    os.chmod(exp / "domains.csv", 0o644)
    with open(exp / "domains.csv", "a", encoding="utf-8") as f:
        f.write("evil.example,1,1,,,,,,,,,,\n")
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "t"]) == 3
    assert "changed after it was exported" in capsys.readouterr().err


# ----- enrichment through a model API (fake server) ----------------------------------------------------------------

class FakeModel(BaseHTTPRequestHandler):
    """Answers like an LLM API would, in the request's provider format. Records every request."""
    seen: list = []
    bad_first = True

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        FakeModel.seen.append({"path": self.path, "headers": dict(self.headers), "body": body})
        if "/v1/messages" in self.path:
            user = body["messages"][0]["content"]
        elif ":generateContent" in self.path:
            user = body["contents"][0]["parts"][0]["text"]
        else:
            user = body["messages"][1]["content"]
        rows = json.loads(user.split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
        answers = []
        for r in rows:
            if "template" in r:
                answers.append({"key": r["key"], "language": "German", "translation_en": "translated",
                                "intent": "credential phishing", "impersonated_brand": "", "theme": "lure",
                                "confidence": "medium", "notes": ""})
            else:
                sector = "aerospace" if FakeModel.bad_first and "rejected" not in user else "technology"
                answers.append({"key": r["key"], "organisation": f"Org {r['key']}", "description": "d",
                                "sector": sector, "hq_country": "", "confidence": "low", "notes": ""})
        text = json.dumps({"answers": answers})
        if "/v1/messages" in self.path:
            resp = {"content": [{"type": "text", "text": text}]}
        elif ":generateContent" in self.path:
            resp = {"candidates": [{"content": {"parts": [{"text": text}]}}]}
        else:
            resp = {"choices": [{"message": {"content": text}}]}
        data = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def fake_model():
    FakeModel.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.mark.parametrize("provider,suffix,env", [
    ("openai-compatible", "/v1", "VALKYRIE_LLM_API_KEY"),
    ("anthropic", "", "ANTHROPIC_API_KEY"),
    ("gemini", "/v1beta", "GEMINI_API_KEY"),
])
def test_enrich_run_with_model_api(tmp_path, fake_model, monkeypatch, provider, suffix, env):
    monkeypatch.setenv(env, "sk-test-SECRET-123")
    root = new_case(tmp_path, campaign_rows())
    exp = _export(root)
    argv = ["sendgrid", "enrich-run", str(root), str(exp), "--provider", provider, "--base-url",
            fake_model + suffix, "--batch", "3"]
    if provider != "anthropic":
        argv += ["--model", "test-model"]
    assert main(argv) == 0
    paths = {r["path"] for r in FakeModel.seen}
    assert any(p.endswith({"openai-compatible": "/chat/completions", "anthropic": "/v1/messages",
                           "gemini": ":generateContent"}[provider]) for p in paths)
    # The first domain answers use a sector outside the vocabulary; they are retried with the problems listed.
    assert any("rejected" in json.dumps(r["body"]) for r in FakeModel.seen)
    js, md = report_json(root)
    en = js["targeting"]["enrichment"]
    assert en["coverage"]["org_domains_enriched"] == 5 and en["coverage"]["campaigns_enriched"] == 4
    assert {r["sector"] for r in en["domains"]["top"]} == {"technology"}
    assert provider in en["imports"][0]["enriched_by"]
    # The key never reaches the case: not in the transcript, the answers, the audit log or the reports.
    for p in root.rglob("*"):
        if p.is_file() and p.suffix in (".csv", ".jsonl", ".json", ".md"):
            assert "SECRET" not in p.read_text(encoding="utf-8", errors="replace"), p
    sent = json.dumps([r["body"] for r in FakeModel.seen])
    for email, _ in RECIPIENTS:
        assert email not in sent
    assert main(["verify", str(root)]) == 0


def test_enrich_run_refuses_external_without_consent_and_missing_key(tmp_path, monkeypatch, capsys):
    root = new_case(tmp_path, campaign_rows())
    exp = _export(root)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "anthropic"]) == 3
    assert "--allow-external" in capsys.readouterr().err
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai", "--model", "m",
                 "--allow-external"]) == 3
    assert "OPENAI_API_KEY" in capsys.readouterr().err
    assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--model", "m",
                 "--base-url", "http://192.0.2.10:8080/v1", "--allow-external"]) == 3
    assert "plain http" in capsys.readouterr().err
