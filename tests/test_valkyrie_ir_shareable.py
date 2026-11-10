"""Tests for the shareable SendGrid report (``sendgrid report CASE --shareable``).

Every input is SYNTHETIC and built inline: activity rows in the documented Email Activity column order (plus columns
an export may add), a zip with a README, a Stats API body and hand-written enrichment answers. All domains are
reserved .example names. Each kind of personal or free text is planted with a marker word, and the tests assert that
none of them reaches any shareable output while the indicators the report is for (sender and link domains,
organization domains with 5 or more recipients, campaign keys) do.
"""

import csv
import hashlib
import hmac
import json
import zipfile
from pathlib import Path

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import shareable  # noqa: E402

T0 = 1759795200  # 2025-10-07T00:00:00Z
W0, W1 = "2025-10-07T00:00:00Z", "2025-10-07T02:00:00Z"
OK = (0, 1)
HEADER = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "credential_id", "subject", "from",
          "email", "asm_group_id", "template_id", "originating_ip", "reason", "outbound_ip", "outbound_ip_type", "mx",
          "attempt", "url", "category", "useragent", "subuser", "columnmarkerqz"]
BIG = ["tina.turner", "jsmith", "anna.adler", "ben.baker", "carla.castro", "david.evans"]   # at bigorg.example
TINY = ["kenji.tanaka", "ottilie.oberst"]                                                 # at tinyorg.example
FREE = ["synthetic-101", "synthetic-102", "synthetic-103"]                               # at gmail.com
RECIPIENTS = ([f"{x}@bigorg.example" for x in BIG] + [f"{x}@tinyorg.example" for x in TINY]
              + [f"{x}@gmail.com" for x in FREE])
URL = "https://login-portal.example/pathmarkerqz/reset?token=querymarkerqz"
# Text that must never reach a shareable output (case-insensitive), besides the recipient addresses.
PLANTED = ["markerqz", "tina", "turner", "jsmith", "kenji", "tanaka", "ottilie", "oberst", "anna.adler", "ben.baker",
           "carla", "david.evans", "synthetic-10", "tinyorg", "localpart", "pathmarker", "querymarker"]


def _row(ts, n, event, email, subject, sender, reason="", url=""):
    return [str(ts), f"msgmarkerqz{n:06d}.filter.0", event, "SG.apikeymarkerqz", f"req{n // 3:05d}", "", subject,
            sender, email, "", "templatemarkerqz", "203.0.113.50" if event == "processed" else "", reason, "", "",
            "mx.bigorg.example" if event == "delivered" else "", "", url, "categorymarkerqz", "uamarkerqz",
            "subusermarkerqz", "cellmarkerqz"]


def _rows():
    out, n = [], 0
    for email in RECIPIENTS:
        lp, dom = email.split("@")
        first = lp.split(".")[0].split("-")[0].capitalize()
        for subject, sender in [
            (f"Subjectmarkerqz invoice for {first}", '"Displaymarkerqz Billing" <localpartmarkerqz@brand-mailer.example>'),
            (f"{lp} your mailbox is full", "it-desk@mailbox-verify.example"),
            ("Shared file from a colleague", f"hr@{dom}" if dom != "gmail.com" else "hr@brand-mailer.example"),
        ]:
            ts = T0 + n * 30
            out.append(_row(ts, n, "processed", email, subject, sender))
            out.append(_row(ts + 5, n, "delivered", email, subject, sender))
            if n % 3 == 0:
                out.append(_row(ts + 9, n, "click", email, subject, sender, url=URL))
            if n % 5 == 0:
                out.append(_row(ts + 7, n, "bounce", email, subject, sender,
                                reason=f"550 5.1.1 reasonmarkerqz {lp} unknown"))
            n += 1
    # a self-spoof: From is the recipient's own address
    out.append(_row(T0 + n * 30, n, "processed", "tina.turner@bigorg.example", "Message from Tina Turner",
                    "Tina Turner <tina.turner@bigorg.example>"))
    return out


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    ev = root / "evidence"
    csv_path = ev / "filenamemarkerqz-export.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(HEADER)
        w.writerows(_rows())
    zp = ev / "supportmarkerqz.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("README.txt", "Support export readmemarkerqz for tina.turner@bigorg.example.\n")
    stats = ev / "stats.json"
    stats.write_text(json.dumps([{"date": "2025-10-07", "stats": [{"metrics": {"processed": 100}}]},
                                 {"date": "2025-10-08", "stats": [{"metrics": {"processed": 7}}]}]))
    common = ["--requested-start", W0, "--requested-end", W1, "--filter", "filtermarkerqz",
              "--note", "notemarkerqz", "--received-from", "suppliermarkerqz"]
    assert main(["intake", str(root), str(csv_path), "--source", "sendgrid-activity-csv", *common]) in OK
    assert main(["intake", str(root), str(zp), "--source", "sendgrid-activity-csv", *common]) in OK
    assert main(["intake", str(root), str(stats), "--source", "sendgrid-stats-json", "--aggregated-by", "day"]) in OK
    return root


def _enrich(root: Path) -> None:
    assert main(["sendgrid", "enrich-export", str(root)]) in OK
    exp = sorted((root / "analysis" / "valkyrie" / "enrichment").glob("export-*"))[-1]

    def read(p):
        with open(p, encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))

    def write(p, header, data):
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(header)
            w.writerows(data)
    write(exp / "filled" / "domains-01.csv",
          ["key", "organization", "description", "sector", "hq_country", "confidence", "notes"],
          [[r["key"], "Orgnamemarkerqz Ltd", "Descmarkerqz of the firm", "government", "Countrymarkerqz", "low",
            "notesmarkerqz"] for r in read(exp / "domains.csv")])
    write(exp / "filled" / "subjects-01.csv",
          ["key", "language", "translation_en", "intent", "impersonated_brand", "theme", "confidence", "notes"],
          [[r["key"], "German", "translationmarkerqz", "credential phishing", "brandmarkerqz", "thememarkerqz",
            "low", "notesmarkerqz"] for r in read(exp / "subjects.csv")])
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "analyst"]) == 0


def _shareable_files(root: Path) -> list[Path]:
    out = sorted((root / "reports").glob("sendgrid-shareable-*"))
    for d in sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-shareable-*")):
        out += sorted(d.rglob("*"))
    return [p for p in out if p.is_file()]


def _assert_clean(files: list[Path]) -> None:
    assert files
    for p in files:
        text = p.read_text(encoding="utf-8")
        low = text.lower()
        for word in PLANTED:
            assert word not in low, f"{word!r} in {p.name}"
        for addr in RECIPIENTS:
            assert addr not in low, f"{addr!r} in {p.name}"
        for word in ("subject", "display"):
            assert f"{word}markerqz" not in low


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    root = _case(tmp_path_factory.mktemp("shareable"))
    _enrich(root)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    return root


def test_no_planted_personal_or_free_text_reaches_a_shareable_output(built):
    files = _shareable_files(built)
    names = {p.name for p in files}
    assert {"organizations.csv", "sender_domains.csv", "link_domains.csv", "campaigns.csv", "hourly.csv",
            "minute_series.csv", "sectors.csv", "intents.csv", "stats_reconciliation.csv"} <= names
    assert any(n.endswith(".md") for n in names) and any(n.endswith(".json") for n in names)
    _assert_clean(files)
    # the full report of the same run still holds the subjects and sender local parts (the planted text is real)
    full = sorted((built / "reports").glob("sendgrid-triage-*.md"))[-1].read_text(encoding="utf-8").lower()
    assert "subjectmarkerqz" in full and "localpartmarkerqz" in full


def test_the_shareable_report_holds_the_indicators(built):
    md = sorted((built / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text(encoding="utf-8")
    js = json.loads(sorted((built / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text(encoding="utf-8"))
    assert "`brand-mailer[.]example`" in md and "`mailbox-verify[.]example`" in md
    assert "`login-portal[.]example`" in md and "`bigorg[.]example`" in md
    assert f"`{shareable.FOLDED}`" in md and f"`{shareable.SMALL_SENDER}`" in md
    orgs = {r["org_domain"]: r for r in js["organizations"]["top"]}
    assert orgs["bigorg.example"]["recipients"] == 6 and orgs["bigorg.example"]["sector"] == "government"
    assert orgs[shareable.FOLDED]["recipients"] == 2 and orgs[shareable.FOLDED]["sector"] is None
    assert orgs[shareable.FOLDED]["country"] is None and orgs[shareable.FOLDED]["mail_host"] is None
    senders = {r["sender_domain"] for r in js["sender_domains"]["top"]}
    assert {"brand-mailer.example", "mailbox-verify.example", shareable.SMALL_SENDER} <= senders
    assert js["originating_ips"]["top"][0]["ip"] == "203.0.113.50"
    # campaign keys are keyed hashes under the case's secret, not the full report's keys; enrichment labels come
    # from the fixed lists only
    full = sorted((built / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]
    with open(full / "campaigns.csv", newline="", encoding="utf-8") as f:
        rows = {r["campaign_id"]: r for r in csv.DictReader(f)}
    secret = bytes.fromhex((built / "analysis" / "valkyrie" / shareable.SECRET_FILE).read_text().strip())
    camps = js["campaigns"]["top"]
    assert camps
    for c in camps:
        r = rows[c["campaign_id"]]
        assert c["campaign_key"] != r["campaign_key"] and len(c["campaign_key"]) == 12
        assert c["campaign_key"] == hmac.new(secret, r["template_key"].encode(), hashlib.sha256).hexdigest()[:12]
    assert {c["enriched_intent"] for c in camps} == {"credential phishing"}
    assert {c["enriched_language"] for c in camps} == {"German"}
    assert "template" not in camps[0] and "example_subject" not in camps[0] and "sender" not in camps[0]
    assert [r["sector"] for r in js["enrichment"]["sectors"] if r["sector"] == "government"]
    # coverage: the README member is listed by number only, the Stats day no export covers is not covered
    assert any(x["role"] == "member-not-parsed" for x in js["other_evidence"])
    days = {r["day"]: r for r in js["stats_reconciliation"]}
    assert days["2025-10-08"]["activity_count_is"] == "not covered"
    assert days["2025-10-08"]["activity_processed_messages"] is None
    assert js["holds"] == shareable.HOLDS and js["leaves_out"] == shareable.LEAVES_OUT
    for key in ("subjects", "senders", "reasons", "recipient_domains", "inventories", "evidence"):
        assert key not in js


def test_shareable_outputs_are_recorded_in_the_audit_log_and_verify(built):
    entries = [json.loads(x) for x in (built / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]
    last = [e for e in entries if e["command"] == "sendgrid report"][-1]
    paths = {o["path"] for o in last["outputs"]}
    assert all(any(p == str(f.relative_to(built)) for p in paths) for f in _shareable_files(built))
    assert last["result"]["shareable"]
    assert main(["verify", str(built)]) == 0


def test_a_recipient_address_in_a_shareable_output_refuses_both_reports(tmp_path, monkeypatch, capsys):
    root = _case(tmp_path)
    real = shareable.render_markdown

    def leaky(*args, **kw):
        return real(*args, **kw) + "\ncontact: anna.adler@bigorg.example\n"
    monkeypatch.setattr(shareable, "render_markdown", leaky)
    assert main(["sendgrid", "report", str(root), "--shareable"]) == 3
    assert "privacy gate" in capsys.readouterr().err
    assert not list((root / "reports").glob("*"))
    assert not list((root / "analysis" / "valkyrie" / "results").glob("*"))
    assert main(["verify", str(root)]) == 0


def test_a_case_without_activity_still_gets_a_shareable_report(tmp_path):
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    stats = root / "evidence" / "stats.json"
    stats.write_text(json.dumps([{"date": "2025-10-07", "stats": [{"metrics": {"processed": 5}}]}]))
    assert main(["intake", str(root), str(stats), "--source", "sendgrid-stats-json", "--aggregated-by", "day"]) in OK
    assert main(["sendgrid", "report", str(root), "--shareable"]) == 1      # nothing to analyze
    md = sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text(encoding="utf-8")
    assert "No activity export has been parsed in this case." in md and "Not evaluable: no activity export." in md
    assert main(["verify", str(root)]) == 0


def test_without_the_option_no_shareable_report_is_written(tmp_path):
    root = _case(tmp_path)
    assert main(["sendgrid", "report", str(root)]) in OK
    assert not list((root / "reports").glob("sendgrid-shareable-*"))
    assert not list((root / "analysis" / "valkyrie" / "results").glob("sendgrid-shareable-*"))


# ----- small groups, unknown recipients and free text in SendGrid's own columns -----------------------------------

def _simple_case(tmp_path, rows, header=HEADER, name="case") -> Path:
    """A case with one SYNTHETIC export of ``rows`` (each: email, From, and optional event and originating_ip)."""
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    p = root / "evidence" / "export.csv"
    out = []
    for n, r in enumerate(rows):
        email, sender = r[0], r[1]
        event = r[2] if len(r) > 2 else "processed"
        rec = _row(T0 + 60 * n, n, event, email, "Your parcel is waiting", sender)
        if len(r) > 3:
            rec[HEADER.index("originating_ip")] = r[3]
        out.append(rec)
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(out)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--requested-start", W0,
                 "--requested-end", W1, "--filter", "k"]) in OK
    return root


BIG6 = [(f"{x}@bigorg.example", "it@brand-mailer.example") for x in BIG]


def test_small_organizations_are_folded_whatever_the_spelling_of_their_domain_as_sender(tmp_path):
    """The From domain is the recipient's own organization domain in another IDN form, or with an ideographic full
    stop: it is still that organization, so it is shown as the small-organization placeholder."""
    root = _simple_case(tmp_path, BIG6 + [
        ("hanna.hoffmann@bücher.example", "hr@xn--bcher-kva.example"),
        ("mo@xn--mnchen-3ya.example", "hr@münchen.example"),
        ("quinn@tinyfive.example", "hr@tinyfive。example"),
        ("rhea@fullstop.example", "hr@fullstop．example"),
    ])
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    files = _shareable_files(root)
    for p in files:
        low = p.read_text(encoding="utf-8").lower()
        for word in ("bcher", "bücher", "mnchen", "münchen", "tinyfive", "fullstop", "hanna", "quinn", "rhea"):
            assert word not in low, f"{word!r} in {p.name}"
    js = json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text(encoding="utf-8"))
    orgs = {r["org_domain"]: r for r in js["organizations"]["top"]}
    assert orgs[shareable.FOLDED]["organizations"] == 4 and "bigorg.example" in orgs
    senders = {r["sender_domain"]: r for r in js["sender_domains"]["top"]}
    assert senders[shareable.SMALL_SENDER]["records"] == 4
    assert set(senders) == {"brand-mailer.example", shareable.SMALL_SENDER}
    camps = {c["sender_domain"] for c in js["campaigns"]["top"]}
    assert "brand-mailer.example" in camps and camps <= {"brand-mailer.example", shareable.SMALL_SENDER,
                                                         shareable.OWN_ORG, shareable.SEVERAL}


@pytest.mark.parametrize("domain,org", [("bücher.example", "xn--bcher-kva.example"),
                                        ("XN--BCHER-KVA.Example.", "xn--bcher-kva.example"),
                                        ("BÜCHER.example.", "xn--bcher-kva.example"),
                                        ("mail.tinyfive。example", "tinyfive.example"),
                                        ("tinyfive｡example", "tinyfive.example"),
                                        ("Tiny\u00adfive．example", "tinyfive.example"),
                                        ("", "")])
def test_canonical_org_reads_every_spelling_of_a_domain_alike(domain, org):
    assert shareable.canonical_org(domain) == org


def test_plus_tag_variants_of_one_mailbox_count_once_for_the_small_group_threshold(tmp_path):
    root = _simple_case(tmp_path, BIG6 + [(f"solo.trader+{i}@solo-trader.example", "it@brand-mailer.example")
                                          for i in range(1, 6)])
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    js = json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text(encoding="utf-8"))
    orgs = {r["org_domain"]: r for r in js["organizations"]["top"]}
    assert "solo-trader.example" not in orgs and orgs[shareable.FOLDED]["organizations"] == 1
    for p in _shareable_files(root):
        assert "solo" not in p.read_text(encoding="utf-8").lower(), p.name


def test_the_shareable_report_is_refused_without_an_email_column_unless_acknowledged(tmp_path, capsys):
    header = [("E-mail" if h == "email" else h) for h in HEADER]      # not an alias: normalizes to e_mail
    root = _simple_case(tmp_path, BIG6 + [("x@bulkmailer-ops.example", "ops@bulkmailer-ops.example")],
                        header=header)
    capsys.readouterr()
    assert main(["sendgrid", "report", str(root), "--shareable"]) == 3
    err = capsys.readouterr().err
    assert "evidence 1 has no column mapped to the recipient field 'email'" in err
    assert "--map COLUMN=email" in err and "--no-recipient-column" in err
    assert not list((root / "reports").glob("*"))
    assert not list((root / "analysis" / "valkyrie" / "results").glob("*"))
    assert main(["sendgrid", "report", str(root), "--shareable", "--no-recipient-column"]) in OK
    md = sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text(encoding="utf-8")
    assert "every file was checked" not in md and "are counted together in the row" not in md
    assert "**Recipients unknown:** No activity export has a recipient (email) column" in md
    assert "sender and link domains may be recipients' own organizations" in md
    js = json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text(encoding="utf-8"))
    assert js["recipients_unknown_in"] == [1] and js["recipients_unknown_in_every_export"] is True
    assert js["read_first"][0].startswith("No activity export has a recipient (email) column")
    assert main(["verify", str(root)]) == 0


def test_one_export_without_an_email_column_is_named_in_the_refusal_and_the_report(tmp_path, capsys):
    root = _simple_case(tmp_path, BIG6)
    header = [("E-mail" if h == "email" else h) for h in HEADER]
    p = root / "evidence" / "second.csv"
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerow(_row(T0 + 3000, 900, "processed", "z@other.example", "Hello", "a@brand-mailer.example"))
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--requested-start", W0,
                 "--requested-end", W1, "--filter", "k"]) in OK
    capsys.readouterr()
    assert main(["sendgrid", "report", str(root), "--shareable"]) == 3
    assert "evidence 2 has no column mapped to the recipient field 'email'" in capsys.readouterr().err
    assert main(["sendgrid", "report", str(root), "--shareable", "--no-recipient-column"]) in OK
    md = sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text(encoding="utf-8")
    assert "**Recipients unknown:** Evidence 2 has no recipient (email) column" in md
    assert "are counted together in the row" in md


def test_free_text_in_the_event_and_originating_ip_columns_never_reaches_the_shareable_report(tmp_path):
    """SYNTHETIC malformed export: SendGrid writes these columns itself, but a mis-mapped column could hold text."""
    root = _simple_case(tmp_path, BIG6 + [
        ("tina.turner@bigorg.example", "it@brand-mailer.example", "zqevent tina turner"),
        ("anna.adler@bigorg.example", "it@brand-mailer.example", "processed", "zqip some person"),
        ("ben.baker@bigorg.example", "it@brand-mailer.example", "processed", "[2001:db8::7]"),
    ])
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    for p in _shareable_files(root):
        low = p.read_text(encoding="utf-8").lower()
        assert "zqevent" not in low and "zqip" not in low and "some person" not in low, p.name
    js = json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text(encoding="utf-8"))
    assert {"event": "other values (1)", "records": 1} in js["events"]
    ips = {r["ip"]: r for r in js["originating_ips"]["top"]}
    # a bracketed address is not a plain IP address: counted with the free text, never shown
    assert ips["values that are not IP addresses (2)"]["records"] == 2
    assert "[2001:db8::7]" not in ips and "2001:db8::7" not in json.dumps(js)
    assert js["originating_ips"]["values_not_ip_addresses"] == 2
    assert list(ips)[-1] == "values that are not IP addresses (2)"
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-shareable-*"))[-1]
    with open(res / "events.csv", newline="", encoding="utf-8") as f:
        assert ["other values (1)", "1"] in list(csv.reader(f))
    # the full report still lists the values as they are (masked where they name a recipient)
    full = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text(encoding="utf-8")
    assert "zqip" in full
