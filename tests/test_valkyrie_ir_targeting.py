"""Tests for the SendGrid targeting analysis, the restricted recipient export and model-assisted enrichment.

All inputs are SYNTHETIC CSVs built inline below in the documented Email Activity column order; none is a capture of
real SendGrid output. Model answers come from a fake HTTP server in this file, not from a real model.
"""

import csv
import json
import os
import re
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


def report_json(root, *args) -> tuple[dict, str]:
    assert main(["sendgrid", "report", str(root), *args]) in OK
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


def test_language_guess_does_not_misread_french_portuguese_or_loanwords():
    # ô, â and î are French and Portuguese letters too; they no longer point at Slovak or Romanian.
    for s in ("Avis d'impôt", "Remboursement d'impôt", "Impôts : remboursement disponible", "Hôpital : rendez-vous",
              "Connaître vos droits"):
        assert lang.guess(s)[0] == "fr", s
    assert lang.guess("Câmara Municipal: aviso")[0] == "pt"
    # English loanwords do not outweigh the subject's own language.
    assert lang.guess("Security alert: nuevo inicio de sesión")[0] == "es"
    assert lang.guess("Security alert: nuovo accesso")[0] == "it"
    assert lang.guess("Neues Login auf Ihrem Account")[0] == "de"
    assert lang.guess("Votre account Microsoft expire")[0] == "fr"
    assert lang.guess("Security alert in your account")[:2] == ("en", "high")
    # A guess that rests on one diacritic and no word is low confidence.
    code, conf, _ = lang.guess("Faturanız hazır")
    assert (code, conf) == ("tr", "low")
    assert lang.guess("Contrôle fiscal")[1] == "low"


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
    assert camps["<rcpt-org> it: ihr postfach ist voll"]["sender"] == "it@<rcpt-org-domain>"
    assert camps["<rcpt-org> it: ihr postfach ist voll"]["personalised_units"] == 8
    assert camps["password expiry notice for <email>"]["lang"] == "en"
    assert camps["お支払い情報の更新のお願い"]["lang"] == "ja"
    ids = sorted(r["campaign_id"] for r in tg["campaigns"]["top"])
    assert ids == ["C0001", "C0002", "C0003", "C0004"]
    pz = tg["trends"]["personalisation"]
    # it@gmail.com to a gmail.com recipient (and gmx.de) is not impersonation of the recipient's organisation.
    assert pz["sender_in_recipient_domain"] == 6 and pz["sender_in_recipient_mailbox_domain"] == 2
    assert pz["subject_has_address"] == 8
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
    js, md = report_json(root, "--no-recipient-column")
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


# ----- review findings: campaigns, privacy, partial columns, domains (SYNTHETIC rows built below) ------------------

def msg_rows(groups, start=0, t0=T0):
    """SYNTHETIC rows: a 'processed' and a 'delivered' record per message. Each group is (sender, subject,
    recipients); sender and subject may be functions of the recipient address."""
    rows, n = [], start
    for sender, subject, rcpts in groups:
        for r in rcpts:
            s = sender(r) if callable(sender) else sender
            subj = subject(r) if callable(subject) else subject
            rows.append(ev(t0 + n * 7, n, "processed", r, subj, s))
            rows.append(ev(t0 + n * 7 + 2, n, "delivered", r, subj, s, mx="mx.example.net"))
            n += 1
    return rows


def results_dir(root) -> Path:
    return sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-*"))[-1]


def shareable_text(root) -> str:
    """Every shareable output: reports, results CSVs and enrichment exports (lower-cased)."""
    parts = []
    for p in list((root / "reports").glob("*")) + list(results_dir(root).glob("*.csv")) + \
            list((root / "analysis" / "valkyrie" / "enrichment").glob("export-*/*.*")):
        if p.is_file():
            parts.append(p.read_text(encoding="utf-8").lower())
    return "\n".join(parts)


def campaigns_by_template(js) -> dict:
    return {r["template"]: r for r in js["targeting"]["campaigns"]["top"]}


def multi_case(tmp_path, files, name="case") -> Path:
    """files: [(file name, rows, header)], each intaken as its own export."""
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    for fn, rows, header in files:
        src = write_csv(root / "evidence" / fn, rows, header)
        assert main(["intake", str(root), str(src), "--source", "sendgrid-activity-csv", "--filter", "t"]) in OK
    return root


SPOOFED = ["s0@gmail.com", "s1@yahoo.com", "s2@acme-corp.example", "s3@firma.de"]


def test_from_addresses_that_are_recipients_never_reach_shareable_outputs_or_the_model(
        tmp_path, fake_model, monkeypatch):
    # Findings: a From address equal to another recipient (CEO fraud, spoofed list members) was published in §8.6,
    # campaigns.csv, the JSON, the enrichment export and enrich-run requests.
    bec = ["ceo.person@victim-corp.example", "carol.q@victim-corp.example", "dave.w@other-org.example"]
    rows = msg_rows([("Chief Exec <CEO.Person@Victim-Corp.example>", "Urgent wire transfer request", bec),
                     (lambda r: SPOOFED[(SPOOFED.index(r) + 1) % 4], "Shared document for you", SPOOFED)])
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    camps = campaigns_by_template(js)
    wire = camps["urgent wire transfer request"]
    assert wire["sender"] == "<recipient address>@victim-corp.example" and wire["units"] == 3
    assert wire["sender_in_rcpt_domain_units"] == 1      # carol.q; the CEO's own copy is 'own address'
    assert camps["shared document for you"]["sender"] == "<recipient address>@<several domains>"
    assert camps["shared document for you"]["units"] == 4 and len(camps) == 2
    senders = {r["from_addr"] for r in js["summary"]["inventories"]["senders"]["top"]}
    assert "<recipient address>@victim-corp.example" in senders and "ceo.person@victim-corp.example" not in senders
    assert js["targeting"]["senders_also_recipients"] == 5
    exp = _export(root)
    text = shareable_text(root)
    for addr in bec + SPOOFED:
        assert addr not in text, addr
    assert "ceo.person" not in text
    # The restricted export lists them in full, with the campaign keys.
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    out = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    listed = {r["from_address"]: r for r in _read(out / "senders_also_recipients.csv")}
    assert set(listed) == {"ceo.person@victim-corp.example", *SPOOFED}
    assert listed["ceo.person@victim-corp.example"]["campaign_keys"] == f"{wire['campaign_id']}={wire['campaign_key']}"
    # Nothing of them goes to the model either.
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", "sk-test")
    assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                 fake_model + "/v1", "--model", "m"]) == 0
    sent = json.dumps([r["body"] for r in FakeModel.seen]).lower()
    assert FakeModel.seen and "<recipient address>@victim-corp.example" in sent
    for addr in bec + SPOOFED:
        assert addr not in sent and addr.split("@")[0] not in sent, addr


def test_example_subjects_and_templates_do_not_spell_out_recipients(tmp_path):
    # Finding: example_subject was the first recipient's personalised subject ('Hello anna.k, your gmail.com ...'),
    # and '(at)' or '&#64;' address forms passed the redaction.
    rcpts = ["quinn.v@mailhost-a.example", "wren.k@mailhost-b.example", "xavi.l@mailhost-c.example",
             "yara.n@victim-corp.example", "zeke.o@other-org.example"]
    obf = ["olga.p@corp-x.example", "piet.r@corp-y.example"]
    rows = msg_rows([
        ("support@helpdesk.example", lambda r: f"Hello {r.split('@')[0]}, your {r.split('@')[1]} mailbox is full",
         rcpts),
        ("alerts@helpdesk.example", lambda r: "Mailbox " + r.replace("@", " (at) " if r.startswith("olga")
                                                                    else "&#64;") + " is full", obf)])
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    camps = campaigns_by_template(js)
    c = camps["hello <rcpt-mailbox>, your <rcpt-domain> mailbox is full"]
    assert c["example_subject"] == "Hello <rcpt-mailbox>, your <rcpt-domain> mailbox is full"
    assert c["personalised_units"] == 5 and c["units"] == 5
    assert camps["mailbox <email> is full"]["example_subject"] == "Mailbox <email> is full"
    subjects = {r["subject"] for r in js["summary"]["inventories"]["subjects"]["top"]}
    assert all("<rcpt-mailbox>" in s for s in subjects if s.startswith("Hello"))
    _export(root)
    text = shareable_text(root)
    for r in rcpts + obf:
        assert r.split("@")[0] not in text, r


def test_model_country_and_language_are_escaped_in_the_markdown(tmp_path):
    # Finding: hq_country and language were shown with clean(), so a '|' shifted columns and links rendered.
    root = new_case(tmp_path, campaign_rows())
    exp = _export(root)
    _write(exp / "filled" / "domains-01.csv", D_HEAD,
           [["acme-corp.example", "Acme", "d", "technology", "Testland | high", "low", ""]])
    key = _read(exp / "subjects.csv")[0]["key"]
    _write(exp / "filled" / "subjects-01.csv", S_HEAD,
           [[key, "[ok](https://e.example) | x", "t", "credential phishing", "", "lure", "low", ""]])
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "test fixture"]) == 0
    _, md = report_json(root)
    row = next(line for line in md.splitlines() if line.startswith("| `acme-corp[.]example`") and "`Acme`" in line)
    assert len([c for c in row.replace("\\|", "").split("|")[1:-1]]) == 7, row
    assert "`Testland \\| high`" in row and row.split("|")[-3].strip() == "low"
    sub = next(line for line in md.splitlines() if "[ok](https://e.example)" in line)
    assert "`[ok](https://e.example) \\| x`" in sub


def test_outcomes_per_recipient_separate_never_delivered_from_a_single_block(tmp_path):
    # Finding: one 'blocked' among nine deliveries made every recipient count as bounced (100%) and the report read
    # that as a scraped list.
    rows, n = [], 0
    for i in range(20):
        for m in range(3):
            e = f"user{i}@corp{i % 4}.example"
            rows.append(ev(T0 + n * 3, n, "processed", e, "Invoice ready"))
            rows.append(ev(T0 + n * 3 + 1, n, "blocked" if m == 0 else "delivered", e, "Invoice ready"))
            n += 1
    for i in range(5):
        e = f"gone{i}@corp9.example"
        rows.append(ev(T0 + n * 3, n, "processed", e, "Invoice ready"))
        rows.append(ev(T0 + n * 3 + 1, n, "bounce", e, "Invoice ready"))
        n += 1
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    q = js["targeting"]["trends"]["list_quality"]
    assert q["recipients_bounced_or_blocked"] == 25 and q["recipients_never_delivered"] == 5
    assert q["recipients_with_outcome"] == 25
    assert "Never delivered (a bounce, block or drop and no delivery): 5 of 25" in md
    assert "had at least one bounce or block" in md


def test_trend_csvs_hold_every_row_not_only_the_top(tmp_path):
    # Finding: earliest_sends.csv and repeat_recipients_by_rank.csv held only --top rows.
    rows, n = [], 0
    for rnd in range(2):
        for i in range(40):
            rows.append(ev(T0 + n, n, "processed", f"r{i}@corp{i % 7}.example", "Account notice"))
            n += 1
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    res = results_dir(root)
    assert len(_read(res / "repeat_recipients_by_rank.csv")) == 40
    assert len(_read(res / "earliest_sends.csv")) == 80
    assert len(js["targeting"]["trends"]["repeat_recipients"]["top"]) == 25
    assert "all are in `repeat_recipients_by_rank.csv`" in md


def test_partial_event_and_mx_columns_give_na_or_lower_bounds_never_zero(tmp_path):
    # Finding: with an event (and mx) column in only some exports, the other export's records counted as 0 sends.
    full = msg_rows([("billing@pay.example", "Invoice overdue", [f"p{i}@alpha.example" for i in range(20)])])
    hb = [h for h in HEADER if h not in ("event", "mx")]
    keep = [HEADER.index(h) for h in hb]
    part = [[r[i] for i in keep] for r in msg_rows(
        [("alerts@coin.example", "Wallet locked", [f"q{i}@beta.example" for i in range(15)]),
         ("billing@pay.example", "Invoice overdue", [f"m{i}@alpha.example" for i in range(5)])], start=500)
            if r[2] == "processed"]
    root = multi_case(tmp_path, [("a.csv", full, HEADER), ("b.csv", part, hb)])
    js, md = report_json(root)
    tg = js["targeting"]
    orgs = {r["org_domain"]: r for r in tg["organisations"]["top"]}
    assert orgs["beta.example"]["processed"] is None and orgs["beta.example"]["delivered"] is None
    assert orgs["beta.example"]["mx_state"] == "not in this export"
    assert orgs["alpha.example"]["processed"] == 20 and orgs["alpha.example"]["records_without_event"] == 5
    camps = campaigns_by_template(js)
    assert camps["wallet locked"]["processed"] is None and camps["wallet locked"]["delivered"] is None
    assert camps["invoice overdue"]["processed"] == 20 and camps["invoice overdue"]["records_without_event"] == 5
    assert tg["trends"]["list_quality"]["records_without_event"] == 20
    assert "| `beta[.]example` | organisation or other | 1 | 15 | n/a | n/a |" in md
    assert "| `alpha[.]example` | organisation or other | 1 | 25 | ≥ 20 | ≥ 20 |" in md
    assert "not in this export (no mx column)" in md and "(not in this export: no mx column)" in md
    assert "event is missing from evidence 2" in md
    hosts = {r["mail_host"]: r for r in tg["mail_hosts"]["top"]}
    assert "(no MX host recorded)" not in hosts
    res = results_dir(root)
    beta = next(r for r in _read(res / "recipient_domains_classified.csv") if r["domain"] == "beta.example")
    assert beta["processed"] == "" and beta["records_without_event"] == "15"
    assert beta["mx_state"] == "not in this export"


def test_subject_placeholders_only_replace_recipient_words_that_vary(tmp_path):
    # Finding: role mailboxes (info@), brands of mailbox providers (Orange, Free) and provider domains were turned into
    # placeholders, splitting one campaign in two. A word that is a piece of a recipient's mailbox name (bill of
    # bill.smith, will of will.jones) is masked in every row of that subject, so the campaign stays whole and the
    # rows cannot be compared; it is not counted as personalisation.
    rows = msg_rows([
        ("alerts@secure-mail.example", "Important information about your account",
         ["info@co1.example", "info@co2.example", "john@co3.example", "mary@co4.example", "sales@co5.example"]),
        ("factures@orange-service.example", "Votre facture Orange est disponible",
         ["jean@orange.fr", "marie@orange.fr", "paul@free.fr", "luc@sfr.fr", "anne@gmail.com"]),
        ("promo@deals.example", "Free gift for you", ["a1@free.fr", "a4@free.fr", "a2@gmail.com", "a3@yahoo.com"]),
        ("billing@pay.example", "Your bill is ready", ["bill.smith@x1.example", "tom@x2.example", "ann@x3.example"]),
        ("security@outlook-team.example", "Your outlook.com mailbox is full",
         ["o1@outlook.com", "o2@hotmail.com", "o3@gmail.com"]),
        ("notice@acct.example", "Your account will be suspended",
         ["will.jones@a1.example", "kate@b1.example", "joe@c1.example"]),
        ("it@helpdesk.example", "Mailbox storage full", ["mail@a2.example", "peter@b2.example", "admin@c2.example"]),
        # real personalisation: the organisation varies, including one whose label is a common word (web.de)
        ("hr@payroll.example", lambda r: f"{r.split('@')[1].split('.')[0].capitalize()} payroll notice",
         ["e1@acme.example", "e2@globex.example", "e3@initech.example", "e4@web.de"]),
        # first name varies; 'info' and 'li' are a common word and a short name
        ("track@parcel.example", lambda r: f"{r.split('.')[0].capitalize()}, your parcel is waiting",
         ["peter.1@x5.example", "maria.2@x6.example", "info.3@x7.example", "li.4@x8.example"]),
    ])
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    camps = campaigns_by_template(js)
    for t in ("important information about your account", "votre facture orange est disponible",
              "free gift for you", "your <rcpt-name> is ready", "your outlook.com mailbox is full",
              "your account <rcpt-name> be suspended", "mailbox storage full"):
        assert t in camps and camps[t]["personalised_units"] == 0, t
    assert camps["<rcpt-org> payroll notice"]["units"] == 4
    assert camps["<rcpt-org> payroll notice"]["personalised_units"] == 4
    assert camps["<rcpt-name>, your parcel is waiting"]["units"] == 4
    assert len(camps) == 9, sorted(camps)
    pz = js["targeting"]["trends"]["personalisation"]
    assert pz["personalised"] == 8


def test_sender_key_is_normalised_and_mailbox_domains_are_not_impersonation(tmp_path):
    # Finding: random local parts gave one campaign per message, subdomains and recipient domains split one sender,
    # and a gmail.com sender writing to gmail.com recipients was reported as impersonation.
    rows = msg_rows([
        (lambda r: f"noreply-{48213 + int(r[2]) * 1117}@rand.example", "Payment received",
         [f"pr{k}@pay{k}.example" for k in range(3)]),
        (lambda r: f"bounce-{'deadbeef0' if r.startswith('h1') else 'cafebabe1'}@mx{r[1]}.mail.example",
         "Delivery report", ["h1@h1.example", "h2@h2.example"]),
        ("noreply@gmail.com", "Shared document", ["b1@gmail.com", "b2@gmail.com", "b3@yahoo.com", "b4@corp9.example"]),
        ("it-support@corp.example", "Mandatory policy acknowledgement",
         ["a@corp.example", "b@corp.example", "c@eu.corp.example", "d@us.corp.example"]),
        (lambda r: "it@" + r.split("@")[1], "Your mailbox is full",
         ["u1@acme.example", "u2@globex.example", "u3@initech.example", "u4@gmail.com"]),
    ])
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    camps = campaigns_by_template(js)
    pay = camps["payment received"]
    assert pay["sender"] == "noreply-#@rand.example" and pay["units"] == 3 and pay["from_addresses"] == 3
    assert "numbers and IDs in the local part shown as #" in pay["sender_note"]
    rep = camps["delivery report"]
    assert rep["sender"] == "bounce-#@mail.example" and "subdomains folded into mail.example" in rep["sender_note"]
    assert camps["shared document"]["sender"] == "noreply@gmail.com" and camps["shared document"]["units"] == 4
    assert camps["shared document"]["sender_in_rcpt_domain_units"] == 0
    pol = camps["mandatory policy acknowledgement"]
    assert pol["units"] == 4 and pol["sender_in_rcpt_domain_units"] == 4
    full = camps["your mailbox is full"]
    assert full["sender"] == "it@<rcpt-org-domain>" and full["units"] == 4
    assert full["sender_in_rcpt_domain_units"] == 3      # not the gmail.com recipient
    assert len(camps) == 5
    pz = js["targeting"]["trends"]["personalisation"]
    assert pz["sender_in_recipient_domain"] == 7 and pz["sender_in_recipient_mailbox_domain"] == 3


def test_registrable_domains_and_domain_classification_edge_cases(tmp_path):
    # Findings: 3-label public suffixes merged distinct organisations; admin.co was typed government; IDN ccTLDs
    # were 'generic TLD'; mail.web.de became its own organisation; 'gmail.com.' was a second Google domain.
    from valkyrie_ir import knowledge
    assert knowledge.registrable_domain("lausd.k12.ca.us") == ("lausd.k12.ca.us", True)
    assert knowledge.registrable_domain("ci.sanjose.ca.us") == ("sanjose.ca.us", True)
    assert knowledge.registrable_domain("tjsp.jus.br")[0] == "tjsp.jus.br"
    assert knowledge.registrable_domain("school.hs.kr")[0] == "school.hs.kr"
    assert knowledge.registrable_domain("pref.osaka.jp")[0] == "pref.osaka.jp"
    assert knowledge.registrable_domain("mail.web.de")[0] == "web.de"
    assert knowledge.registrable_domain("okul.k12.tr")[0] == "okul.k12.tr"
    rcpts = ["c@lausd.k12.ca.us", "d@sandiegounified.k12.ca.us", "e@ci.sanjose.ca.us", "f@tjsp.jus.br",
             "g@trf1.jus.br", "j@admin.co", "k@xn--e1afmkfd.xn--p1ai", "l@пример.рф", "m@mail.web.de",
             "n@gmail.com", "n2@gmail.com.", "o@x.unknownzz"]
    root = new_case(tmp_path, msg_rows([("news@sender.example", "Hello world", rcpts)]))
    js, _ = report_json(root)
    tg = js["targeting"]
    orgs = {r["org_domain"]: r for r in tg["organisations"]["top"]}
    assert {"lausd.k12.ca.us", "sandiegounified.k12.ca.us", "sanjose.ca.us", "tjsp.jus.br", "trf1.jus.br"} <= set(orgs)
    assert "ca.us" not in orgs and "jus.br" not in orgs and "web.de" not in orgs
    assert orgs["admin.co"]["domain_type"] == "organisation or other"
    doms = {r["domain"]: r for r in _read(results_dir(root) / "recipient_domains_classified.csv")}
    assert doms["пример.рф"]["country"] == "Russia"
    assert doms["xn--e1afmkfd.xn--p1ai"]["country_basis"] == "country-code TLD"
    assert doms["x.unknownzz"]["country_basis"] == "generic TLD"
    assert doms["mail.web.de"]["mailbox_provider"] == "WEB.DE"
    assert "gmail.com." not in doms and doms["gmail.com"]["recipients"] == "2"
    google = next(r for r in tg["mailbox_providers"]["top"] if r["provider"] == "Google")
    assert google["domains"] == 1


def test_campaign_languages_are_loaded_as_json_and_guessed_once_per_subject(tmp_path, monkeypatch):
    # Finding: per-campaign language results were bound as five Python lists (about 70 µs per element), which took
    # minutes with hundreds of thousands of campaigns.
    # Each sender sends to three recipients, so the senders are not one-off senders (which would be grouped).
    # One sender holds most messages of each subject, so the other two are not rotated senders of one campaign.
    rows = msg_rows([(f"s{i}@brand{i}.example", f"Notice about {w}",
                      [f"r{i}{k}@corp.example" for k in ("abcde" if i < 6 else "a")])
                     for i, w in enumerate(["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"] * 3)])
    root = new_case(tmp_path, rows)
    from valkyrie_ir import store
    from valkyrie_ir.case import Case
    from valkyrie_ir.sendgrid import analyze, targeting
    case = Case.open(str(root)) if hasattr(Case, "open") else Case(str(root))
    con = store.connect(case, read_only=True)
    try:
        analyze.prepare(case, con)
        avail = analyze.field_availability(case)
        targeting.build(con, avail)
        seen, calls = [], []
        real = lang.guess

        def guess(s):
            calls.append(s)
            return real(s)
        monkeypatch.setattr(lang, "guess", guess)

        class Spy:
            def execute(self, sql, params=None):
                seen.extend(p for p in (params or []) if isinstance(p, list))
                return con.execute(sql, params) if params is not None else con.execute(sql)

            def __getattr__(self, k):
                return getattr(con, k)
        tg = targeting.analyze(Spy(), avail, 25)
    finally:
        con.close()
    assert tg["campaigns"]["total"] == 18
    assert not seen, "no Python list may be bound as a query parameter"
    assert len(calls) == len(set(calls)) == 6       # 18 campaigns, 6 distinct example subjects


def test_without_message_id_messages_are_counted_once(tmp_path):
    # Finding: without message_id every record (processed, delivered, open) counted as a message.
    hdr = [h for h in HEADER if h not in ("message_id", "recv_message_id")]
    keep = [HEADER.index(h) for h in hdr]
    rows = []
    for i in range(10):
        for k, e in enumerate(("processed", "delivered", "open")):
            rows.append([c for j, c in enumerate(ev(T0 + i * 10 + k, i, e, f"person{i}@corp{i}.example",
                                                    f"Corp{i} payroll notice", "hr@payroll.example"))
                         if j in keep])
    root = new_case(tmp_path, rows, header=hdr)
    js, md = report_json(root)
    c = campaigns_by_template(js)["<rcpt-org> payroll notice"]
    assert c["units"] == 10 and c["personalised_units"] == 10 and c["units_without_message_id"] == 10
    pz = js["targeting"]["trends"]["personalisation"]
    assert pz["units"] == 10 and pz["units_by_processed_record"] == 10
    assert "10 of 10 messages (100.0%; 10 of them counted from 'processed' records" in md
    # Without an event column as well, every record is a unit and the report says 'records'.
    hdr2 = [h for h in hdr if h != "event"]
    keep2 = [hdr.index(h) for h in hdr2]
    root2 = new_case(tmp_path, [[r[j] for j in keep2] for r in rows], name="noevent", header=hdr2)
    js2, md2 = report_json(root2)
    assert js2["targeting"]["trends"]["personalisation"]["units_by_record"] == 30
    assert "messages or records" in md2


def test_numbers_in_any_script_become_hash(tmp_path):
    # Finding: full-width and Arabic-Indic digits were not normalised, so per-recipient numbers split campaigns.
    jp = ["１２３４５", "６７８９０", "５５５５１"]
    ar = ["١٢٣٤", "٥٦٧٨"]
    rows = msg_rows([
        ("info@shop-jp.example", lambda r: f"【重要】ご注文番号{jp[int(r[1])]}の確認",
         ["k0@docomo.ne.jp", "k1@docomo.ne.jp", "k2@docomo.ne.jp"]),
        ("billing@ar.example", lambda r: f"فاتورة رقم {ar[int(r[1])]}", ["u0@mail-ar.example", "u1@mail-ar.example"])])
    root = new_case(tmp_path, rows)
    js, _ = report_json(root)
    camps = campaigns_by_template(js)
    assert camps["【重要】ご注文番号#の確認"]["units"] == 3
    assert camps["فاتورة رقم #"]["units"] == 2 and len(camps) == 2


def test_campaign_keys_are_stable_when_evidence_is_added(tmp_path):
    # Finding: campaign IDs are renumbered after a later intake and the restricted export had no stable key.
    a = msg_rows([("a@one.example", "Alpha notice", ["r1@x1.example", "r2@x2.example"]),
                  ("b@two.example", "Bravo notice", ["r3@x3.example"])], t0=T0 + 1000)
    root = new_case(tmp_path, a)
    js1, md1 = report_json(root)
    keys1 = {r["template"]: (r["campaign_id"], r["campaign_key"]) for r in js1["targeting"]["campaigns"]["top"]}
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    out = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    cr = _read(out / "campaign_recipients.csv")
    assert {(r["campaign_id"], r["campaign_key"]) for r in cr} == set(keys1.values())
    assert all("=" in r["campaign_keys"] for r in _read(out / "recipients.csv"))
    assert f"`{keys1['alpha notice'][1]}`" in md1
    b = msg_rows([("c@three.example", "Charlie notice", ["r5@x5.example"])], start=900, t0=T0 - 10000)
    src = write_csv(root / "evidence" / "b.csv", b)
    assert main(["intake", str(root), str(src), "--source", "sendgrid-activity-csv", "--filter", "t"]) in OK
    js2, _ = report_json(root)
    keys2 = {r["template"]: (r["campaign_id"], r["campaign_key"]) for r in js2["targeting"]["campaigns"]["top"]}
    assert keys2["charlie notice"][0] == "C0001"                     # IDs renumber by first send ...
    assert keys2["alpha notice"][0] != keys1["alpha notice"][0]
    for t in ("alpha notice", "bravo notice"):                       # ... keys do not
        assert keys2[t][1] == keys1[t][1]
    exp = _export(root)
    assert {r["campaign_key"] for r in _read(exp / "subjects.csv")} == {k for _, k in keys2.values()}


# ----- second review (SYNTHETIC rows built below) ------------------------------------------------------------------

def leaks(text: str, addrs) -> list[str]:
    """Recipient addresses found in ``text`` (lower case): written out, or as mailbox name and domain on one line."""
    out = []
    for a in addrs:
        lp, dom = a.split("@")
        forms = (a, f"{lp} at {dom}", f"{lp} @ {dom}", f"{lp}@ {dom}", f"{lp} (at) {dom}", f"{lp}&#64;{dom}")
        out += [f for f in forms if f in text]
        tok = re.compile(r"(?<![a-z0-9._+\-])" + re.escape(lp) + r"(?![a-z0-9_+\-])")
        out += [f"{lp} + {dom}: {line[:120]}" for line in text.splitlines() if dom in line and tok.search(line)][:1]
    return out


def model_text() -> str:
    """What the fake model was sent: one line per question row (the fixed instructions are left out, so that a
    vocabulary word such as 'support' is not read as a mailbox name next to a domain)."""
    lines = []
    for r in FakeModel.seen:
        user = r["body"]["messages"][-1]["content"]
        rows = json.loads(user.split("<<<ROWS", 1)[1].split("ROWS>>>")[0])
        lines += [json.dumps(q, ensure_ascii=False) for q in rows]
        lines.append(user.split("ROWS>>>", 1)[1])
    return "\n".join(lines).lower()


ROLE_LPS = ["john.k12", "maria.s7", "peter.m3", "anna.b9", "info", "sales", "office", "support", "mark", "bill",
            "jd", "hr", "admin", "rechnung"]


def test_mailbox_names_that_are_words_or_short_are_masked_and_still_grouped(tmp_path, fake_model, monkeypatch):
    # Finding N1: personalised subjects for role, common-word and one- or two-letter mailbox names ('Hello info, your
    # co4-firm.example mailbox is full') were not masked; each became its own campaign and reached every shareable
    # output and the model.
    parcel = [f"{lp}@pa{i}-firm.example" for i, lp in enumerate(ROLE_LPS)]
    full = [f"{lp}@mb{i}-firm.example" for i, lp in enumerate(ROLE_LPS)]
    rows = msg_rows([
        ("track@parcel.example", lambda r: f"{r.split('@')[0].split('.')[0].capitalize()}, your parcel is waiting",
         parcel),
        ("it@helpdesk.example", lambda r: f"Hello {r.split('@')[0]}, your {r.split('@')[1]} mailbox is full", full),
        ("it@help-j.example", "Dear jd, the password for acme-j.example expires", ["jd@acme-j.example"]),
        # 'a' is this recipient's mailbox name and an ordinary word for the others: masked in every row of the
        # subject, one campaign, not personalised
        ("news@shop.example", "You have a new message", ["a@q1.example", "bob@q2.example", "carol@q3.example",
                                                         "dan@q4.example"]),
    ])
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    camps = campaigns_by_template(js)
    p = camps["<rcpt-name>, your parcel is waiting"]
    assert p["units"] == len(ROLE_LPS) and p["personalised_units"] == len(ROLE_LPS)
    f = camps["hello <rcpt-mailbox>, your <rcpt-domain> mailbox is full"]
    assert f["units"] == len(ROLE_LPS) and f["personalised_units"] == len(ROLE_LPS)
    assert camps["dear <rcpt-mailbox>, the password for acme-j.example expires"]["units"] == 1
    n = camps["you have <rcpt-mailbox> new message"]
    assert n["units"] == 4 and n["personalised_units"] == 0
    assert len(camps) == 4, sorted(camps)
    subjects = {r["subject"] for r in js["summary"]["inventories"]["subjects"]["top"]}
    assert "You have <rcpt-mailbox> new message" in subjects      # masked in every row
    assert not any(s.startswith("You have a") for s in subjects)
    assert not any(s.startswith(("Hello ", "Dear ")) and "<rcpt-mailbox>" not in s for s in subjects)
    exp = _export(root)
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", "sk-test-placeholder")
    assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                 fake_model + "/v1", "--model", "m"]) == 0
    report_json(root)
    everyone = parcel + full + ["jd@acme-j.example"]
    assert leaks(shareable_text(root), everyone) == []
    assert FakeModel.seen and leaks(model_text(), everyone) == []


def test_from_and_recipient_addresses_are_compared_normalised(tmp_path, fake_model, monkeypatch):
    # Finding N2: a From address that is a recipient was published when the two differed by a trailing dot, an IDN
    # spelling, '(at)' or '&#64;', a quote in the local part, or when a recipient address was written with spaces in a
    # subject or a display name.
    rows = msg_rows([
        ("Tina T <Tina.T@Victim-A.example.>", "Wire request",
         ["tina.t@victim-a.example", "u1@other-a.example", "u2@other-b.example"]),
        ("u3@other-c.example", "Board pack", ["zed.q@corp-z.example."]),
        ("zed.q@corp-z.example", "Board pack", ["u4@other-d.example", "u5@other-e.example"]),
        ("u6@other-f.example", "Документ", ["anna@пример.рф"]),
        ("anna@xn--e1afmkfd.xn--p1ai", "Документ", ["u7@other-g.example", "u8@other-h.example"]),
        ("u9@other-i.example", "Note", ["kim.l@corp-k.example", "o'brien@x-a.example"]),
        ("kim.l (at) corp-k.example", "Quick task", ["u10@other-j.example"]),
        ("kim.l&#64;corp-k.example", "Quick task", ["u11@other-k.example"]),
        ('"x" <o\'brien@x-a.example>', "Hi", ["u12@other-l.example", "u13@other-m.example"]),
        ("help@spam-k.example", lambda r: {"u14@other-n.example": "Reply to tina.t @ victim-a.example",
                                           "u15@other-o.example": "Reply to tina.t at victim-a.example.",
                                           "u16@other-p.example": "Reply to tina.t@ victim-a.example"}[r],
         ["u14@other-n.example", "u15@other-o.example", "u16@other-p.example"]),
        ("tina.t at victim-a.example <billing@pay-l.example>", "Invoice", ["u17@other-q.example"]),
        # another recipient's mailbox name next to its domain
        ("it@help-z.example", "Hello zed.q, your corp-z.example mailbox", ["u18@other-r.example"]),
    ])
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    senders = {(r["template"], r["sender"]) for r in js["targeting"]["campaigns"]["top"]}
    for t, d in (("wire request", "victim-a.example"), ("board pack", "corp-z.example"),
                 ("документ", "xn--e1afmkfd.xn--p1ai"), ("quick task", "corp-k.example"), ("hi", "x-a.example")):
        assert (t, f"<recipient address>@{d}") in senders, (t, sorted(senders))
    assert js["targeting"]["senders_also_recipients"] == 5
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    out = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    listed = {r["from_address"] for r in _read(out / "senders_also_recipients.csv")}
    assert listed == {"tina.t@victim-a.example", "zed.q@corp-z.example", "anna@xn--e1afmkfd.xn--p1ai",
                      "kim.l@corp-k.example", "o'brien@x-a.example"}
    exp = _export(root)
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", "sk-test-placeholder")
    assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                 fake_model + "/v1", "--model", "m"]) == 0
    report_json(root)
    people = ["tina.t@victim-a.example", "zed.q@corp-z.example", "anna@xn--e1afmkfd.xn--p1ai",
              "kim.l@corp-k.example", "o'brien@x-a.example"]
    text = shareable_text(root)
    assert leaks(text, people) == [] and "anna@пример.рф" not in text
    assert leaks(model_text(), people) == []


def test_one_off_spoofed_senders_form_one_campaign(tmp_path):
    # Finding N3: From addresses taken from a list but not recipients in this evidence each formed a one-message
    # campaign ('nuovo accesso al tuo account' split into hundreds).
    listed = [f"r{i}.p@list{i}.example" for i in range(3)]
    rows = msg_rows([
        ("news@digest.example", "Weekly digest", listed),
        (lambda r: listed[int(r[1])] if int(r[1]) < 3 else f"x{r[1]}.y@spoof{r[1]}.example",
         "Nuovo accesso al tuo account", [f"t{i}@target{i}.example" for i in range(8)]),
        ("security@bank.example", "Nuovo accesso al tuo account", [f"b{i}@bank-c{i}.example" for i in range(5)]),
        # two one-off senders are not enough to be grouped
        (lambda r: f"z{r[1]}@solo{r[1]}.example", "Fattura disponibile", ["v1@w1.example", "v2@w2.example"]),
    ])
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    rows_ = [r for r in js["targeting"]["campaigns"]["top"] if r["template"] == "nuovo accesso al tuo account"]
    assert len(rows_) == 2
    spoof = next(r for r in rows_ if r["sender"].startswith("<various From addresses>"))
    assert spoof["sender"] == "<various From addresses>@<several domains>" and spoof["units"] == 8
    assert spoof["from_addresses"] == 8 and "3 of them also recipient addresses" in spoof["sender_note"]
    assert next(r for r in rows_ if r is not spoof)["sender"] == "security@bank.example"
    assert len([r for r in js["targeting"]["campaigns"]["top"] if r["template"] == "fattura disponibile"]) == 2
    assert "<various From addresses>@<several domains>" in md
    assert leaks(shareable_text(root), listed) == []


def test_event_counts_are_empty_not_zero_for_rows_without_an_event_column(tmp_path):
    # Finding N4: campaign_hourly.csv 'processed' and recipient_domains_classified.csv 'recipients_processed' read 0
    # for rows whose records all come from an export without an event column.
    full = msg_rows([("billing@pay.example", "Invoice overdue", [f"p{i}@alpha.example" for i in range(4)])])
    hb = [h for h in HEADER if h not in ("event", "mx")]
    keep = [HEADER.index(h) for h in hb]
    part = [[r[i] for i in keep] for r in msg_rows(
        [("alerts@coin.example", "Wallet locked", [f"q{i}@beta.example" for i in range(3)])], start=500,
        t0=T0 + 2 * 86400) if r[2] == "processed"]
    root = multi_case(tmp_path, [("a.csv", full, HEADER), ("b.csv", part, hb)])
    report_json(root)
    res = results_dir(root)
    hours = _read(res / "campaign_hourly.csv")
    wallet = [r for r in hours if r["records"] == r["records_without_event"]]
    assert wallet and all(r["processed"] == "" for r in wallet)
    assert any(r["processed"] == "4" for r in hours)
    doms = {r["domain"]: r for r in _read(res / "recipient_domains_classified.csv")}
    assert doms["beta.example"]["recipients_processed"] == "" and doms["alpha.example"]["recipients_processed"] == "4"


def test_campaign_keys_hash_masked_values_and_lengthen_only_where_they_collide(tmp_path, monkeypatch):
    # Findings: the key was a hash of the unmasked sender next to the shown template, so a masked sender could be
    # recovered by testing guesses; and one collision lengthened every key of the case.
    import hashlib
    rows = msg_rows([("bob.jones@partner.example", "Invoice 4471 overdue", ["carol@corp.example", "dan@corp.example"]),
                     ("x@y.example", "Hello", ["bob.jones@partner.example"])]
                    + [(f"s{i}@brand{i}.example", f"Notice {w}", [f"r{i}{k}@c.example" for k in "abc"])
                       for i, w in enumerate("alpha bravo charlie delta echo foxtrot golf hotel india juliet".split())])
    root = new_case(tmp_path, rows)
    js, _ = report_json(root)
    inv = campaigns_by_template(js)["invoice # overdue"]
    assert inv["sender"] == "<recipient address>@partner.example"
    want = hashlib.sha256("<recipient address>@partner.example\ninvoice # overdue".encode()).hexdigest()
    assert inv["template_key"] == want and inv["campaign_key"] == want[:12]
    assert hashlib.sha256(b"bob.jones@partner.example\ninvoice # overdue").hexdigest() != want
    # With one-digit keys (forced here) most keys collide: only those lengthen, the others keep one digit.
    from valkyrie_ir.sendgrid import targeting
    monkeypatch.setattr(targeting, "CAMPAIGN_KEY_LENGTHS", (1, 2))
    js2, _ = report_json(root)
    camps = js2["targeting"]["campaigns"]["top"]
    full = [c["template_key"] for c in camps]
    for c in camps:
        k = c["campaign_key"]
        assert c["template_key"].startswith(k)
        uniq1 = sum(t[:1] == k[:1] for t in full) == 1
        uniq2 = sum(t[:2] == c["template_key"][:2] for t in full) == 1
        assert len(k) == (1 if uniq1 else 2 if uniq2 else 64), (k, uniq1, uniq2)
    assert len({c["campaign_key"] for c in camps}) == len(camps)


# ----- third review (SYNTHETIC rows built below) -------------------------------------------------------------------

def mailbox_leaks(text: str, addrs) -> list[str]:
    """Mailbox names of ``addrs`` found in ``text`` (lower case) wherever the characters around them are not ASCII
    letters or digits (the boundary the masking uses)."""
    out = []
    for a in addrs:
        lp = a.split("@")[0].lower()
        pat = re.compile(r"(?<![a-z0-9])" + re.escape(lp) + r"(?![a-z0-9])")
        out += [f"{lp}: {line[:160]}" for line in text.splitlines() if pat.search(line)][:1]
    return out


def word_in(lp: str, s: str) -> bool:
    return re.search(r"(?<![a-z0-9])" + re.escape(lp) + r"(?![a-z0-9])", s.lower()) is not None


def all_text(root) -> str:
    """Shareable outputs plus the enrichment transcripts (lower case, JSON escapes decoded)."""
    parts = [shareable_text(root)]
    for p in (root / "analysis" / "valkyrie" / "enrichment").glob("export-*/llm-*/transcript.jsonl"):
        parts += [json.dumps(json.loads(x), ensure_ascii=False).lower()
                  for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
    return "\n".join(parts)


def run_model(root, fake_model, monkeypatch) -> None:
    exp = _export(root)
    monkeypatch.setenv("VALKYRIE_LLM_API_KEY", "sk-test-placeholder")
    assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                 fake_model + "/v1", "--model", "m"]) == 0
    report_json(root)


UNIQ = ["zqa.lp7@ua0-corp.example", "zqb.lp8@ua1-corp.example", "zqc_lp9@ua2-corp.example"]
SHORT = ["info@rb0-corp.example", "jd@rb1-corp.example", "a@rb2-corp.example", "mark@rb3-corp.example"]


def test_own_mailbox_name_is_masked_whatever_stands_around_it(tmp_path, fake_model, monkeypatch):
    # Finding: a mailbox name joined to '_', '-', '+' or a file extension ('Scan_anna.k_20261009.pdf',
    # 'Remittance_anna.k_x-corp.example.html') was left in templates, §6 subjects, the enrichment export and the model
    # rows, and each such message was its own campaign.
    lp = lambda r: r.split("@")[0]   # noqa: E731
    everyone = UNIQ + SHORT
    rows = msg_rows([
        ("scanner@office-scan.example", lambda r: f"Scan_{lp(r)}_20261009.pdf", everyone),
        ("ap@remit-x.example", lambda r: f"Remittance_{lp(r)}_{r.split('@')[1]}.html", everyone),
        ("voice@vm-notify.example", lambda r: f"Voicemail-{lp(r)}-0042", everyone),
        ("docs@doc-share.example", lambda r: f"Document {lp(r)}.pdf is ready", everyone),
        ("billing@bill-pl.example", lambda r: f"{lp(r)}+invoice ready", everyone),
        # single messages, each from its own sender
        ("voice@vm1.example", "Voicemail-zqs.one-0042", ["zqs.one@us0-corp.example"]),
        ("docs@ds1.example", "Document zqt.two.pdf is ready", ["zqt.two@us1-corp.example"]),
        ("scan@sc1.example", "Scan_jd_20261009.pdf", ["jd@us2-corp.example"]),
    ])
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    camps = js["targeting"]["campaigns"]["top"]
    by_sender = {}
    for c in camps:
        by_sender.setdefault(c["sender"], []).append(c)
    want = {"scanner@office-scan.example": "scan_<rcpt-mailbox>_#.pdf",
            "ap@remit-x.example": "remittance_<rcpt-mailbox>_<rcpt-domain>.html",
            "voice@vm-notify.example": "voicemail-<rcpt-mailbox>-#",
            "docs@doc-share.example": "document <rcpt-mailbox>.pdf is ready",
            "billing@bill-pl.example": "<rcpt-mailbox>+invoice ready",
            "voice@vm1.example": "voicemail-<rcpt-mailbox>-#",
            "docs@ds1.example": "document <rcpt-mailbox>.pdf is ready",
            "scan@sc1.example": "scan_<rcpt-mailbox>_#.pdf"}
    for sender, template in want.items():
        assert [c["template"] for c in by_sender[sender]] == [template], (sender, by_sender[sender])
        n = len(everyone) if sender in ("scanner@office-scan.example", "ap@remit-x.example",
                                        "voice@vm-notify.example", "docs@doc-share.example",
                                        "billing@bill-pl.example") else 1
        assert by_sender[sender][0]["units"] == n and by_sender[sender][0]["personalised_units"] == n
    assert len(camps) == len(want)
    shown = [c["template"] for c in camps] + [c["example_subject"] for c in camps] + \
        [r["subject"] for r in js["summary"]["inventories"]["subjects"]["top"]]
    for s in shown:
        for a in everyone + ["zqs.one@x", "zqt.two@x"]:
            assert not word_in(a.split("@")[0], s), (a, s)
    run_model(root, fake_model, monkeypatch)
    assert mailbox_leaks(all_text(root) + "\n" + model_text(), UNIQ + ["zqs.one@x", "zqt.two@x"]) == []


def test_other_recipients_named_with_their_domain_in_any_spelling_are_masked(tmp_path, fake_model, monkeypatch):
    # Finding: other recipients' mailbox names next to their domain were masked only when the domain was written in
    # plain ASCII; a Unicode domain, its xn-- form and a subdomain ('mail.x-corp.example') left them in place.
    def group(sender, lps, dom, subject, shown_dom=None):
        rcpts = [f"{x}@{dom}" for x in lps]
        return (sender, lambda r: subject.format(*[x for x in lps if x != r.split("@")[0]], shown_dom or dom), rcpts)
    idn = "пример-ix.рф"
    rows = msg_rows([
        group("cal@meet-y.example", ["ab", "cd", "ef"], "пример-iv.рф", "Встреча: {0}, {1} ({2})"),
        group("cal@meet-z.example", ["gh", "ij", "kl"], idn, "Meeting: {0}, {1} ({2})", idn.encode("idna").decode()),
        group("f@files-sd.example", ["mn", "op", "qr"], "sd-corp.example", "Files for {0} and {1} on mail.{2}"),
        group("c@cal-u.example", ["st", "uv", "wx"], "ud2-shared.example", "Meeting with {0} and {1} ({2}.)",
              "UD2-SHARED.EXAMPLE"),
    ])
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    camps = js["targeting"]["campaigns"]["top"]
    assert len(camps) == 4, [c["template"] for c in camps]
    for c in camps:
        assert c["units"] == 3 and c["template"].count("<rcpt-mailbox>") == 2, c["template"]
        assert c["example_subject"].count("<rcpt-mailbox>") == 2, c["example_subject"]
    for r in js["summary"]["inventories"]["subjects"]["top"]:
        assert r["subject"].count("<rcpt-mailbox>") == 2, r["subject"]
    run_model(root, fake_model, monkeypatch)
    for line in model_text().splitlines():
        if '"example_subject"' in line:
            assert json.loads(line)["example_subject"].count("<rcpt-mailbox>") == 2, line


def test_colleague_mailbox_names_are_masked_and_the_lure_is_one_campaign(tmp_path, fake_model, monkeypatch):
    # Finding: 'tina.turner has sent you a secure message' sent to tina's colleagues showed her mailbox name, which
    # with the campaign's only recipient domain spells out her address.
    dom = "victim-c.example"
    staff = ["tinaqz.turner", "joeqz.brown", "jsmithqz", "mariaqz.rossi", "liqz.wei"]
    rows = msg_rows([
        ("secure@msg-c.example",
         lambda r: ("joeqz.brown" if r.startswith("tinaqz.turner@") else "tinaqz.turner")
         + " has sent you a secure message", [f"{s}@{dom}" for s in staff]),
        ("files@share-c.example",
         lambda r: ("liqz.wei" if r.startswith("jsmithqz@") else "jsmithqz") + " shared a file with you",
         [f"{s}@{dom}" for s in staff])])
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    camps = campaigns_by_template(js)
    assert set(camps) == {"<rcpt-mailbox> has sent you a secure message", "<rcpt-mailbox> shared a file with you"}
    assert all(c["units"] == 5 for c in camps.values())
    run_model(root, fake_model, monkeypatch)
    assert mailbox_leaks(all_text(root) + "\n" + model_text(), [f"{s}@{dom}" for s in staff]) == []


def _with(row, **kw):
    """A copy of an activity row with some columns set."""
    out = list(row)
    for k, v in kw.items():
        out[HEADER.index(k)] = v
    return out


def test_bounce_reasons_mask_the_recipient_mailbox_name(tmp_path):
    # Finding: 'sendmail' style reasons ('550 5.1.1 anna.k... User unknown') and 'mailbox anna.k on x-corp.example is
    # full' showed the mailbox name, and with it the address.
    rcpts = [f"bn{i}qz.k@bn{i}-corp.example" for i in range(4)] + ["info@bn9-corp.example"]
    rows = []
    for n, r in enumerate(rcpts):
        lp, dom = r.split("@")
        rows.append(ev(T0 + n * 7, n, "processed", r, "Your parcel", "post@parcel-x.example"))
        reason = f"550 5.1.1 {lp}... User unknown" if n % 2 == 0 else f"552 mailbox {lp} on {dom} is full"
        rows.append(_with(ev(T0 + n * 7 + 1, n, "bounce", r, "Your parcel", "post@parcel-x.example"), reason=reason))
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    reasons = {r["reason"]: r["records"] for r in js["summary"]["inventories"]["reasons"]["top"]}
    assert reasons == {"550 5.1.1 <rcpt-mailbox>... User unknown": 3,
                       "552 mailbox <rcpt-mailbox> on bn1-corp.example is full": 1,
                       "552 mailbox <rcpt-mailbox> on bn3-corp.example is full": 1}, reasons
    assert mailbox_leaks(shareable_text(root), rcpts[:4]) == []
    assert "550 5.1.1 info..." not in shareable_text(root)


def test_personalised_from_display_names_and_local_parts_are_masked(tmp_path, fake_model, monkeypatch):
    # Finding: a display name holding the recipient's mailbox name (and domain), and a From local part equal to it,
    # were shown in §6, campaigns and the model rows; the local part split one sender into one campaign per recipient.
    dn = [f"dn{i}qz.k@dn{i}-corp.example" for i in range(3)]
    fl = [f"fl{i}qz.k@fl{i}-corp.example" for i in range(3)]
    f3 = [f"f3{i}qz.k@f3{i}-corp.example" for i in range(3)]
    pt = [f"pt{i}qz.k@pt{i}-corp.example" for i in range(3)]
    lp = lambda r: r.split("@")[0]   # noqa: E731
    rows = msg_rows([
        (lambda r: f"\"{lp(r)} | {r.split('@')[1]}\" <n{lp(r)[2]}@mailer-q.example>", "Mailbox notice", dn),
        (lambda r: f"{lp(r)}@secure-mailer.example", "Security alert", fl),
        (lambda r: f"\"{lp(r)}\" <d{lp(r)[2]}@mailer-r.example>", "Mailbox notice 2", dn),
        ("x@other-pt.example", "Quarterly numbers", pt),
        (lambda r: f"{lp(pt[int(r[1])])}+hr@{pt[int(r[1])].split('@')[1]}", "Payroll update",
         [f"z{i}@other-pt{i}.example" for i in range(3)]),
        # a fixed sender whose local part one of its recipients has as mailbox name: masked for all its rows
        ("hr@payroll-q.example", "Payslip", ["hr@hq0-corp.example", "u1@hq1-corp.example", "u2@hq2-corp.example"]),
    ] + [(lambda r: f"{lp(r)}@secure-mailer2.example", "Account locked", f3)] * 3)
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    camps = js["targeting"]["campaigns"]["top"]
    senders = {(c["sender"], c["template"]): c["units"] for c in camps}
    assert senders[("<rcpt-mailbox>@secure-mailer.example", "security alert")] == 3
    assert senders[("<rcpt-mailbox>@secure-mailer2.example", "account locked")] == 9
    assert senders[("<rcpt-mailbox>@payroll-q.example", "payslip")] == 3
    shown = {r["from_addr"]: r for r in js["summary"]["inventories"]["senders"]["top"]}
    assert "<rcpt-mailbox>@secure-mailer.example" in shown and "<rcpt-mailbox>@secure-mailer2.example" in shown
    for r in shown.values():
        assert "qz.k" not in (r.get("display_name") or "") and "qz.k" not in r["from_addr"], r
    assert js["targeting"]["senders_also_recipients"] == 3     # the '+hr' From addresses are recipient addresses
    run_model(root, fake_model, monkeypatch)
    assert mailbox_leaks(all_text(root) + "\n" + model_text(), dn + fl + f3 + pt) == []


def test_link_hosts_that_spell_out_the_recipient_are_masked(tmp_path):
    # Finding: personalised link hosts ('anna.k%40x-corp.example.phish.example', 'anna.k.x-corp.example.phish...')
    # were listed in link_domains.csv, campaign_link_domains.csv and the report.
    rcpts = [f"lk{i}qz.k@lk{i}-corp.example" for i in range(3)]
    rows = []
    for n, r in enumerate(rcpts):
        lp, dom = r.split("@")
        rows.append(ev(T0 + n * 7, n, "processed", r, "Shared file", "f@share-l.example"))
        rows.append(ev(T0 + n * 7 + 1, n, "click", r, "Shared file", "f@share-l.example",
                       url=f"https://{lp}%40{dom}.phish-l.example/login"))
        rows.append(ev(T0 + n * 7 + 2, n, "click", r, "Shared file", "f@share-l.example",
                       url=f"https://{lp}.{dom}.phish-s.example/login"))
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    hosts = {r["url_domain"]: r for r in js["summary"]["inventories"]["link_domains"]["top"]}
    assert set(hosts) == {"<rcpt-mailbox>@<rcpt-domain>.phish-l.example",
                          "<rcpt-mailbox>.<rcpt-domain>.phish-s.example"}, hosts
    assert all(h["clicks"] == 3 and h["idn_flags"] == "recipient details masked" for h in hosts.values())
    per_campaign = {r["url_domain"] for r in _read(results_dir(root) / "campaign_link_domains.csv")}
    assert per_campaign == set(hosts)
    assert mailbox_leaks(shareable_text(root), rcpts) == []
    for r in rcpts:
        assert r.split("@")[1] + ".phish" not in shareable_text(root)


def test_mailto_from_and_nfd_subjects_are_compared_normalised(tmp_path):
    # Finding: a 'mailto:' From was not read as the recipient address it holds, and a subject in NFD did not match the
    # NFC recipient list, so the mailbox name stayed in it.
    import unicodedata
    nf = [f"jörgnf{i}qz.k@nf{i}-corp.example" for i in range(3)]
    rows = msg_rows([
        ("x@other-mt.example", "Hello", ["mtqz.k@mt-corp.example"]),
        ("mailto:mtqz.k@mt-corp.example", "Wire request", [f"u{i}@other-m{i}.example" for i in range(3)]),
        ("konto@bank-x.example", lambda r: unicodedata.normalize("NFD", f"Hallo {r.split('@')[0].capitalize()}, "
                                                                         f"Ihr Konto"), nf),
    ])
    root = new_case(tmp_path, rows)
    js, md = report_json(root)
    camps = campaigns_by_template(js)
    assert camps["wire request"]["sender"] == "<recipient address>@mt-corp.example"
    assert camps["hallo <rcpt-mailbox>, ihr konto"]["units"] == 3
    text = unicodedata.normalize("NFC", shareable_text(root))
    assert "mtqz.k" not in text and mailbox_leaks(text, nf) == []


def test_one_off_senders_that_share_a_normalised_key_are_one_campaign(tmp_path):
    # Finding: one-off status was judged on the normalised key (security#@mail0.example), so three different From
    # addresses that normalise alike counted as one sender with three messages: 20 campaigns for one subject.
    rows = []
    for n in range(60):
        frm, to = f"security{100000 + n * 7919}@mail{n % 20}.example", f"user{n}@victim{n % 7}.example"
        rows.append(ev(T0 + n * 5, n, "processed", to, "nuovo accesso al tuo account", frm))
    root = new_case(tmp_path, rows)
    js, _ = report_json(root)
    camps = js["targeting"]["campaigns"]["top"]
    assert len(camps) == 1 and camps[0]["units"] == 60
    assert camps[0]["sender"] == "<various From addresses>@<several domains>"
    assert "none used for more than 1 of the 60 messages" in camps[0]["sender_note"]


def test_subjects_with_first_and_last_names_form_one_campaign(tmp_path):
    # Finding: only the first name was taken from firstname.lastname@ mailboxes, so each surname kept its own
    # campaign ('dear <rcpt-name> garcia, ...'), and an accented name (José) was not recognised at all.
    first = ["john", "maria", "peter", "anna", "luca", "sofia", "pierre", "claire", "hans", "greta"]
    last = ["smith", "garcia", "muller", "rossi", "dubois", "ivanov", "tanaka", "chen", "hassan", "lopez"]
    rcpts = [f"{f}.{l}@acme-corp.example" for f, l in zip(first, last)] + \
            [f"{f}.{l}@globex.example" for f, l in zip(first, reversed(last))]

    def parts(r):
        f, l = r.split("@")[0].split(".")
        return f.capitalize(), l.capitalize()
    accented = ["josé.garcía@empresa-x.es", "jose.lopez@empresa-x.es", "maría.núñez@empresa-x.es",
                "sören.berg@empresa-x.es", "zoë.smith@empresa-x.es"]
    # mailbox names that do not spell the whole name: the message joins the template it matches word for word
    odd = {"kchen@acme-corp.example": "Dear Kenji Chen, your payslip is ready",
           "kenji@globex.example": "Dear Kenji Tanaka, your payslip is ready"}
    rows = msg_rows([
        ("hr@payroll-notice.example", lambda r: "Dear {} {}, your payslip is ready".format(*parts(r)), rcpts),
        ("hr@payroll-notice.example", lambda r: odd[r], list(odd)),
        ("it@helpdesk-notice.example", lambda r: "{1}, {0}: password expires today".format(
            *(parts(r)[0], parts(r)[1].upper())), rcpts),
        ("ceo@exec-notice.example", lambda r: f"Quick favour, {parts(r)[0]}?", rcpts),
        ("avisos@facturas-y.example",
         lambda r: {"jose": "José", "zoë": "Zoë"}.get(r.split(".")[0], r.split(".")[0].capitalize())
         + ", su factura está disponible", accented),
    ])
    root = new_case(tmp_path, rows)
    js, _ = report_json(root)
    camps = campaigns_by_template(js)
    assert camps["dear <rcpt-name> <rcpt-name>, your payslip is ready"]["units"] == 22
    assert camps["<rcpt-name>, <rcpt-name>: password expires today"]["units"] == 20
    assert camps["quick favour, <rcpt-name>?"]["units"] == 20
    assert camps["<rcpt-name>, su factura está disponible"]["units"] == 5
    assert len(camps) == 4, sorted(camps)
    assert camps["dear <rcpt-name> <rcpt-name>, your payslip is ready"]["personalised_units"] == 21  # not kchen's
    assert camps["dear <rcpt-name> <rcpt-name>, your payslip is ready"]["example_subject"] == \
        "Dear <rcpt-name> <rcpt-name>, your payslip is ready"
    for c in camps.values():
        if not c["template"].startswith("dear"):
            assert c["personalised_units"] == c["units"]


def test_senders_rotated_in_batches_form_one_campaign(tmp_path):
    # Finding: one subject sent from six random local parts at one domain, five messages each, was six campaigns
    # (17,832 campaigns for 12 lures at 1M rows).
    import random
    rnd = random.Random(7)
    rows, n = [], 0
    for b in range(6):
        frm = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(7)) + "@bulk-y.example"
        for k in range(5):
            rows.append(ev(T0 + n * 5, n, "processed", f"r{n}@target{n % 9}.example",
                           "Action required: verify your mailbox", frm))
            n += 1
    # one sender holding most of a subject's messages is not a rotation: it keeps its own campaign
    for k in range(10):
        rows.append(ev(T0 + n * 5, n, "processed", f"s{k}@shop-c{k}.example", "Weekly offers", "news@shop.example"))
        n += 1
    for frm in ("deals@shop.example", "promo@shop.example"):
        rows.append(ev(T0 + n * 5, n, "processed", f"t{n}@shop-d.example", "Weekly offers", frm))
        n += 1
    root = new_case(tmp_path, rows)
    js, _ = report_json(root)
    camps = js["targeting"]["campaigns"]["top"]
    rot = [c for c in camps if c["template"] == "action required: verify your mailbox"]
    assert len(rot) == 1 and rot[0]["units"] == 30
    assert rot[0]["sender"] == "<various From addresses>@bulk-y.example"
    assert "6 From addresses, none used for more than 5 of the 30 messages" in rot[0]["sender_note"]
    offers = {c["sender"]: c["units"] for c in camps if c["template"] == "weekly offers"}
    assert offers == {"news@shop.example": 10, "deals@shop.example": 1, "promo@shop.example": 1}


def test_a_recipient_address_sending_many_messages_keeps_its_own_campaign(tmp_path):
    # Finding: a recipient address used as From for ten messages was folded into the '<various From addresses>'
    # campaign of three one-off senders, under a note saying each sent at most two.
    rows = msg_rows([(lambda r: f"spoof{r[1]}@x{r[1]}-mail.example", "Payment failed",
                      [f"u{i}@corp.example" for i in range(3)]),
                     ("boss@corp.example", "Payment failed", [f"w{i}@corp.example" for i in range(10)]),
                     ("x@y.example", "hello", ["boss@corp.example"])])
    root = new_case(tmp_path, rows)
    js, _ = report_json(root)
    camps = {c["sender"]: c for c in js["targeting"]["campaigns"]["top"] if c["template"] == "payment failed"}
    assert camps["<various From addresses>@<several domains>"]["units"] == 3
    assert "none used for more than 1 of the 3 messages" in camps["<various From addresses>@<several domains>"][
        "sender_note"]
    assert camps["<recipient address>@corp.example"]["units"] == 10


def _mixed_case(tmp_path, name="case"):
    """Export 1 with an event column; export 2 without event and mx columns (sends to beta and gamma)."""
    full = msg_rows([("billing@pay.example", "Invoice overdue", [f"p{i}@alpha.example" for i in range(4)])])
    hb = [h for h in HEADER if h not in ("event", "mx")]
    keep = [HEADER.index(h) for h in hb]
    part = [[r[i] for i in keep] for r in msg_rows(
        [("alerts@coin.example", "Wallet locked", [f"q{i}@beta.example" for i in range(3)]),
         ("billing@pay.example", "Invoice overdue", [f"z{i}@gamma.example" for i in range(2)])],
        start=500, t0=T0 + 2 * 86400) if r[2] == "processed"]
    return multi_case(tmp_path, [("a.csv", full, HEADER), ("b.csv", part, hb)], name=name)


def test_restricted_export_counts_are_empty_when_the_records_cannot_answer(tmp_path):
    # Finding: recipients seen only in an export without an event column had 'sends 0, delivered 0, clicks 0' in the
    # breach-notification list, and without message_id every recipient had 'messages 0'.
    root = _mixed_case(tmp_path)
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    out = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    rc = {r["email"]: r for r in _read(out / "recipients.csv")}
    for e in ("q0@beta.example", "z1@gamma.example"):
        assert all(rc[e][k] == "" for k in ("sends", "delivered", "bounced_or_blocked", "opens", "clicks")), rc[e]
        assert rc[e]["records_without_event"] == "1" and rc[e]["messages"] == "1"
    assert rc["p0@alpha.example"]["sends"] == "1" and rc["p0@alpha.example"]["delivered"] == "1"
    cr = {(r["campaign_id"], r["email"]): r for r in _read(out / "campaign_recipients.csv")}
    z0 = next(r for (c, e), r in cr.items() if e == "z0@gamma.example")
    assert z0["sends"] == "" and z0["clicks"] == "" and z0["records_without_event"] == "1"
    # Without message_id or recv_message_id, messages cannot be counted: empty, never 0.
    head = [h for h in HEADER if h not in ("message_id", "recv_message_id")]
    keep = [HEADER.index(h) for h in head]
    rows = [[r[i] for i in keep] for r in msg_rows([("boss@corp.example", "Wire", ["a1@corp.example",
                                                                                     "a2@corp.example",
                                                                                     "a3@corp.example"]),
                                                     ("x@y.example", "hi", ["boss@corp.example"])])]
    root2 = new_case(tmp_path, rows, name="nomid", header=head)
    assert main(["sendgrid", "recipients", str(root2), "--include-personal-data"]) == 0
    out2 = sorted((root2 / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    assert all(r["messages"] == "" for r in _read(out2 / "recipients.csv"))
    boss = _read(out2 / "senders_also_recipients.csv")
    assert [r["messages"] for r in boss] == [""] and boss[0]["sends"] == "3"


def test_section_6_7_and_series_show_na_not_zero_for_rows_without_events(tmp_path):
    # Finding: §6 and §7 tables and the time series read 0 for rows whose records all come from the export without
    # an event column.
    root = _mixed_case(tmp_path)
    js, md = report_json(root)
    res = results_dir(root)
    doms = {r["domain"]: r for r in _read(res / "recipient_domains.csv")}
    assert doms["beta.example"]["processed"] == "" and doms["beta.example"]["records_without_event"] == "3"
    assert doms["alpha.example"]["processed"] == "4" and doms["alpha.example"]["records_without_event"] == "0"
    snd = {r["from_addr"]: r for r in _read(res / "senders.csv")}
    assert snd["alerts@coin.example"]["processed"] == ""
    assert snd["billing@pay.example"]["processed"] == "4" and snd["billing@pay.example"]["records_without_event"] == "2"
    subj = {r["subject"]: r for r in _read(res / "subjects.csv")}
    assert subj["Wallet locked"]["processed"] == ""
    days = {r["day"]: r for r in _read(res / "daily.csv")}
    no_ev = [d for d in days.values() if d["records"] != "0" and d["records"] == d["records_without_event"]]
    assert no_ev and all(d["processed"] == "" for d in no_ev)
    hours = [r for r in _read(res / "hourly.csv") if r["records"] != "0"]
    assert all(r["processed"] == "" for r in hours if r["records"] == r["records_without_event"])
    minutes = [r for r in _read(res / "minute_series.csv") if r["records"] != "0"]
    assert any(r["processed"] == "" for r in minutes) and any(r["processed"] == "4" or r["processed"] == "1"
                                                             for r in minutes)
    assert "| `beta[.]example` | 3 | n/a | n/a |" in md
    assert "| `billing@pay.example` |  | ≥ 4 | 10 |" in md
    assert "| `alerts@coin.example` |  | n/a | 3 |" in md


def test_enrichment_counts_are_na_or_lower_bounds_without_event_columns(tmp_path):
    # Finding: the export's domains.csv, §9, enriched_domains.csv, sectors.csv and intents.csv gave processed and
    # clicked as 0 (no event column) or as plain numbers that were lower bounds (some exports without one).
    root = _mixed_case(tmp_path)
    exp = _export(root)
    doms = {r["key"]: r for r in _read(exp / "domains.csv")}
    assert doms["beta.example"]["processed"] == "" and doms["beta.example"]["records_without_event"] == "3"
    assert doms["alpha.example"]["processed"] == "4"
    subjects = _read(exp / "subjects.csv")
    _write(exp / "filled" / "domains-01.csv", D_HEAD,
           [[k, "Org", "d", "government", "", "low", ""] for k in doms])
    _write(exp / "filled" / "subjects-01.csv", S_HEAD,
           [[r["key"], "English", "t", "credential phishing", "", "x", "low", ""] for r in subjects])
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "test fixture"]) == 0
    js, md = report_json(root)
    en = js["targeting"]["enrichment"]
    gov = next(r for r in en["sectors"] if r["sector"] == "government")
    assert gov["processed"] == 4 and gov["records_without_event"] == 5
    intent = next(r for r in en["intents"] if r["intent"] == "credential phishing")
    assert intent["processed"] == 4 and intent["records_without_event"] == 5
    assert "| government | 3 | 9 | ≥ 4 | ≥ 0 |" in md and "| credential phishing | 2 | ≥ 4 |" in md
    ed = {r["org_domain"]: r for r in _read(results_dir(root) / "enriched_domains.csv")}
    assert ed["beta.example"]["processed"] == "" and ed["beta.example"]["clickers"] == ""
    # No event column at all: n/a everywhere.
    hb = [h for h in HEADER if h not in ("event", "mx")]
    keep = [HEADER.index(h) for h in hb]
    sent = msg_rows([("alerts@coin.example", "Wallet locked", [f"q{i}@beta.example" for i in range(3)])])
    rows = [[r[i] for i in keep] for r in sent if r[2] == "processed"]
    root2 = new_case(tmp_path, rows, name="noev", header=hb)
    exp2 = _export(root2)
    assert _read(exp2 / "domains.csv")[0]["processed"] == ""
    _write(exp2 / "filled" / "domains-01.csv", D_HEAD, [["beta.example", "Org", "d", "government", "", "low", ""]])
    assert main(["sendgrid", "enrich-import", str(root2), str(exp2), "--enriched-by", "test fixture"]) == 0
    _, md2 = report_json(root2)
    assert "| government | 1 | 3 | n/a | n/a |" in md2
    assert {r["processed"] for r in _read(results_dir(root2) / "sectors.csv")} == {""}


def test_campaign_counts_that_need_absent_columns_are_na(tmp_path):
    # Finding: originating_ips, link_domains, template_ids and request_keys were 0 in campaigns.csv and the JSON when
    # the exports had no such columns.
    head = ["processed", "message_id", "event", "subject", "from", "email"]
    keep = [HEADER.index(h) for h in head]
    rows = []
    for n in range(3):
        r = ev(T0 + n * 7, n * 10, "processed", f"u{n}@corp.example", "Parcel waiting", "post@x.example")
        rows += [[r[i] for i in keep], [x if h != "event" else "click" for x, h in zip([r[i] for i in keep], head)]]
    root = new_case(tmp_path, rows, header=head)
    js, md = report_json(root)
    c = js["targeting"]["campaigns"]["top"][0]
    assert c["clicks"] == 3
    for k in ("originating_ips", "link_domains", "template_ids", "top_originating_ip"):
        assert c[k] is None, (k, c[k])
    assert c["request_keys"] == 3
    row = _read(results_dir(root) / "campaigns.csv")[0]
    for col in ("originating_ips", "link_domains", "template_ids"):
        name = next(k for k in row if k.startswith(col + " (n/a: "))
        assert row[name] == "", (name, row[name])
    # Without message_id and recv_message_id, request keys cannot be counted either.
    head2 = ["processed", "event", "subject", "from", "email"]
    keep2 = [HEADER.index(h) for h in head2]
    rows2 = [[ev(T0 + n, n, "processed", f"u{n}@corp.example", "Parcel waiting", "post@x.example")[i] for i in keep2]
             for n in range(3)]
    root2 = new_case(tmp_path, rows2, name="nomid", header=head2)
    js2, _ = report_json(root2)
    assert js2["targeting"]["campaigns"]["top"][0]["request_keys"] is None
