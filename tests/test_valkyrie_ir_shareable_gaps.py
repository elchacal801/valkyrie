"""Tests for the gaps the second re-check found in the shareable SendGrid report: originating_ip values that are not
plain addresses, recipient addresses after '%' and similar characters, small organizations in link hosts and
look-alike sender domains, percent-encoded delimiters in link hosts, campaign keys that could be recomputed from
guesses, tenants of hosting platforms, spelling variants and sectors of small organizations, digit pieces in link
hosts, and what section 13 states about the privacy gate.

Every input is SYNTHETIC and built inline: activity rows in the documented Email Activity column order, reserved
.example domains, made-up names, and enrichment answers written by the test. Nothing here is a capture of real
SendGrid output.
"""

import csv
import hashlib
import hmac
import json
import os
from pathlib import Path

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir import knowledge  # noqa: E402
from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import privacy, shareable  # noqa: E402
from valkyrie_ir.sendgrid.analyze import ip_class  # noqa: E402

HEADER = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "credential_id", "subject", "from",
          "email", "asm_group_id", "template_id", "originating_ip", "reason", "outbound_ip", "outbound_ip_type", "mx",
          "attempt", "url", "category", "useragent", "subuser"]
T0 = 1759795200  # 2025-10-07T00:00:00Z
W0, W1 = "2025-10-07T00:00:00Z", "2025-10-07T06:00:00Z"
OK = (0, 1)
BIG = [f"{x}@bigorg.example" for x in ("tina.turner", "jsmith", "anna.adler", "ben.baker", "carla.castro", "jo")]
TINY = [f"{x}@tinyfive.example" for x in ("anna.berg", "jonas.keller", "lea.wolf", "info")]
SENDER = "it@brand-mailer.example"


def row(n, email, event="processed", sender=SENDER, subject="Your parcel is waiting", ip=None, url=""):
    """One SYNTHETIC activity row; ``ip`` None: SendGrid's usual value (an address on 'processed' records only)."""
    return [str(T0 + 20 * n), f"m{n:06d}.f.0", event, "", f"req{n:06d}", "", subject, sender, email, "", "",
            ("203.0.113.50" if event == "processed" else "") if ip is None else ip, "", "", "", "", "", url, "", "",
            ""]


def base_rows(emails=BIG, start=0, sender=SENDER):
    return [row(start + i, e, sender=sender) for i, e in enumerate(emails)]


def make_case(tmp_path, rows, name="case", header=HEADER, extra_files=()) -> Path:
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    for fn, rs, hd in [("export.csv", rows, header), *extra_files]:
        p = root / "evidence" / fn
        with open(p, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(hd)
            w.writerows(rs)
        assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--requested-start", W0,
                     "--requested-end", W1, "--filter", "k"]) in OK
    return root


def files(root: Path) -> list[Path]:
    out = sorted((root / "reports").glob("sendgrid-shareable-*"))
    for d in sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-shareable-*")):
        out += sorted(d.rglob("*"))
    return [p for p in out if p.is_file()]


def text_of(root: Path) -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in files(root)).lower()


def sjson(root: Path) -> dict:
    return json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text(encoding="utf-8"))


def smd(root: Path) -> str:
    return sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text(encoding="utf-8")


def table(root: Path, name: str) -> list[dict]:
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-shareable-*"))[-1]
    with open(res / name, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def full_md(root: Path) -> str:
    return sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text(encoding="utf-8")


# ----- originating_ip values that are not plain addresses ----------------------------------------------------------

@pytest.mark.parametrize("value,plain", [
    ("198.51.100.7", True), ("2001:DB8::1", True), ("::ffff:198.51.100.7", True), ("fe80::1", True),
    ("fe80::1%eth0", False), ("fe80::4%jo@bigorg.example", False), ("[2001:db8::1]", False),
    ("198.51.100.7/24", False), ("198.51.100.7:443", False), (" 198.51.100.7", False), ("", False),
    ("host name", False)])
def test_ip_class_reads_only_plain_addresses(value, plain):
    assert (ip_class(value) != "not an IP address") is plain


def test_originating_ip_values_with_a_zone_suffix_or_text_are_counted_and_never_shown(tmp_path):
    # Analyst problem: 'fe80::4%jo@bigorg.example' read as an IPv6 address, so a recipient address, another
    # address and a person's name reached the shareable report and the gate did not refuse it.
    rows = base_rows() + [row(20, BIG[0], ip="fe80::4%jo@bigorg.example"),
                          row(21, BIG[1], ip="fe80::5%dr.hans.muster@clinic.example"),
                          row(22, BIG[2], ip="fe80::6%Hans-Muster-Laptop"),
                          row(23, BIG[3], ip="[2001:db8::9]"),
                          row(24, BIG[4], ip="fe80::7%jsmith@bigorg.example")]
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    low = text_of(root)
    for word in ("fe80", "hans", "muster", "clinic", "laptop", "2001:db8", "jsmith", "jo@"):
        assert word not in low, word
    js = sjson(root)
    ips = {r["ip"]: r for r in js["originating_ips"]["top"]}
    assert js["originating_ips"]["values_not_ip_addresses"] == 5
    assert ips["values that are not IP addresses (5)"]["records"] == 5
    assert set(ips) == {"203.0.113.50", "values that are not IP addresses (5)"}
    assert js["last_send"]["originating_ip"] == shareable.NOT_IP
    # The full report shows the values with their e-mail-like text redacted, and is not refused.
    full = full_md(root)
    assert "`fe80::<email>`" in full
    for addr in ("jo@bigorg.example", "jsmith@bigorg.example", "dr.hans.muster@clinic.example"):
        assert addr not in full.lower()
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("text", ["fe80::4%jo@harbourline.example", "x%2fjo@harbourline.example",
                                  "u=3djo@harbourline.example", "q?u=jo%40harbourline.example",
                                  "https://x.example/~jo@harbourline.example", "x#jo@harbourline.example",
                                  "fe80::4%karin.moreno@harbourline.example", "fe80::4%jo at harbourline dot example"])
def test_the_gate_finds_a_recipient_address_after_a_zone_suffix_path_or_query(text):
    names = privacy.Names([("jo@harbourline.example", "harbourline.example", "harbourline.example", False),
                           ("karin.moreno@harbourline.example", "harbourline.example", "harbourline.example", False)])
    gate = names.gate()
    assert gate.address_lines(privacy.normalize(text))
    assert gate.mask_value(text)[1]
    assert "jo@" not in privacy.redact(text, names.keys) and "moreno@" not in privacy.redact(text, names.keys)


def test_another_address_that_ends_like_a_recipient_address_is_not_one():
    names = privacy.Names([("jo@harbourline.example", "harbourline.example", "harbourline.example", False)])
    gate = names.gate()
    for text in ("x-jo@harbourline.example", "ajo@harbourline.example", "jo.x@harbourline.example"):
        assert gate.address_lines(privacy.normalize(text)) == [], text


def test_a_recipient_address_after_a_zone_suffix_in_a_shareable_output_refuses_both_reports(tmp_path, monkeypatch,
                                                                                          capsys):
    root = make_case(tmp_path, base_rows())
    real = shareable.render_markdown

    def leaky(*args, **kw):
        return real(*args, **kw) + "\nclient fe80::4%jo@bigorg.example\n"
    monkeypatch.setattr(shareable, "render_markdown", leaky)
    assert main(["sendgrid", "report", str(root), "--shareable"]) == 3
    assert "privacy gate" in capsys.readouterr().err
    assert not list((root / "reports").glob("*"))
    assert main(["verify", str(root)]) == 0


# ----- small organizations in link hosts and sender domains --------------------------------------------------------

LURES = ["https://tinyfive-example.sharepoint-docs.example/x", "https://tinyfive.example.evil.example/x",
         "https://login-tinyfive.evil.example/x", "https://tinyfive.evil.example/x", "https://tinyfive.example/x",
         "https://portal.tinyfive.example/x", "https://securetinyfivelogin.evil.example/x",
         "https://" + "bücher-login.evil.example".encode("idna").decode("ascii") + "/x"]


def test_small_organizations_are_hidden_in_link_hosts_and_look_alike_sender_domains(tmp_path):
    # Analyst problem: organizations.csv folded tinyfive.example (4 recipients), but link_domains.csv named it and
    # lure hosts built from its domain, and a look-alike sender domain was shown.
    rows = base_rows() + base_rows(TINY, 10) + [row(15, "hanna@bücher.example")]
    n = 20
    for e in TINY:
        for u in LURES:
            rows.append(row(n, e, "click", url=u))
            n += 1
    rows += [row(n, "synthetic-9@gmail.com"),
             row(n + 1, "synthetic-9@gmail.com", "click", url="https://tinyfive.example/y"),
             row(n + 2, "synthetic-8@gmail.com", sender="hr@tinyfive-example.com"),
             row(n + 3, BIG[0], "click", url="https://bigorg-login.evil.example/x"),
             row(n + 4, BIG[1], "click", url="https://secure-login.evil.example/x")]
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    low = text_of(root)
    for word in ("tinyfive", "bcher", "bücher", "hanna"):
        assert word not in low, word
    links = {r["url_domain"]: r for r in table(root, "link_domains.csv")}
    small, label = shareable.SMALL_SENDER, shareable.SMALL_LABEL
    assert int(links[small]["clicks"]) == 9 and int(links[small]["raw_forms"]) == 2
    assert {f"login-{label}.evil.example", f"{label}.sharepoint-docs.example", f"secure{label}login.evil.example",
            f"{label}-login.evil.example"} <= set(links)
    assert links[f"login-{label}.evil.example"]["idn_flags"] == "recipient organization masked"
    # indicators of organizations with 5 or more recipients, and common words, stay readable
    assert "bigorg-login.evil.example" in links and "secure-login.evil.example" in links
    senders = {r["sender_domain"] for r in table(root, "sender_domains.csv")}
    assert f"{label}.com" in senders and "brand-mailer.example" in senders
    orgs = {r["org_domain"]: r for r in sjson(root)["organizations"]["top"]}
    assert orgs[shareable.FOLDED]["organizations"] == 2 and "bigorg.example" in orgs
    md = smd(root)
    assert f"`{small}`" in md and f"`login-{label}[.]evil[.]example`" in md
    assert main(["verify", str(root)]) == 0


def test_small_organization_masking_reads_runs_of_labels_joined_forms_and_unicode_labels():
    so = shareable.SmallOrgs(["tinyfive.example", "xn--bcher-kva.example", "secure.example", "ab.example"])
    label = shareable.SMALL_LABEL
    cases = {
        "tinyfive.example.evil.example": f"{label}.evil.example",
        "tinyfive-example.sharepoint-docs.example": f"{label}.sharepoint-docs.example",
        "tinyfiveexample.evil.example": f"{label}.evil.example",
        "www.tinyfive.example": shareable.SMALL_SENDER,
        "TinyFive.Example.": shareable.SMALL_SENDER,
        "tinyfive.github.io": f"{label}.github.io",
        "<rcpt-name>-tinyfive.evil.example": f"<rcpt-name>-{label}.evil.example",
        "secure-login.evil.example": "secure-login.evil.example",      # a common word is not looked for alone
        "secure-example.evil.example": f"{label}.evil.example",       # ... its domain joined with '-' is
        "ab-login.evil.example": "ab-login.evil.example",             # too short on its own
        "evil.example": "evil.example",
    }
    for host, want in cases.items():
        assert so.mask(host)[0] == want, host
    assert shareable.SmallOrgs([]).mask("tinyfive.evil.example")[0] == "tinyfive.evil.example"


@pytest.mark.parametrize("domain,org", [("[tinyfive.example]", "tinyfive.example"),
                                        ("tinyfive..example", "tinyfive.example"),
                                        ("mail..tinyfive.example.", "tinyfive.example"),
                                        ("phish-kit.github.io", "phish-kit.github.io")])
def test_canonical_org_reads_brackets_empty_labels_and_platform_tenants(domain, org):
    assert shareable.canonical_org(domain) == org


def test_bracketed_and_double_dot_spellings_of_a_small_organization_are_folded_as_senders(tmp_path):
    rows = base_rows() + base_rows(TINY, 10) + [
        row(20, "synthetic-1@gmail.com", sender="hr@[tinyfive.example]"),
        row(21, "synthetic-2@gmail.com", sender="hr@tinyfive..example")]
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    assert "tinyfive" not in text_of(root)
    senders = {r["sender_domain"]: r for r in table(root, "sender_domains.csv")}
    assert set(senders) == {"brand-mailer.example", shareable.SMALL_SENDER}
    assert int(senders[shareable.SMALL_SENDER]["records"]) == 2


# ----- percent-encoded delimiters in link hosts --------------------------------------------------------------------

ENCODED = ["https://evil.example%2Freset%3Fuser%3Dhans.muster%26token%3D9f8e7d6c5b4a/",
           "https://evil2.example%3Fe%3Da2FyaW4ubW9yZW5vQGJpZ2NvcnAuZXhhbXBsZQ%3D%3D/",
           "https://evil3.example%2F~hans.muster%2Fcv.pdf/", "https://evil4.example%23hans-muster/",
           "https://evil6.example%20hans%20muster/", "https://[fe80::1%25hansmuster]/x"]


def test_percent_encoded_delimiters_never_put_a_path_or_query_into_link_domains(tmp_path):
    rows = base_rows() + [row(20 + i, f"synthetic-{i}@gmail.com", "click", url=u) for i, u in enumerate(ENCODED)]
    rows.append(row(40, "synthetic-9@gmail.com", "click", url="https://good-host.example/a?b=c"))
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    low = text_of(root)
    for word in ("hans", "muster", "reset", "token", "cv.pdf", "a2fyaw4", "fe80", "evil2", "evil6"):
        assert word not in low, word
    links = {r["url_domain"]: r for r in table(root, "link_domains.csv")}
    assert set(links) == {"good-host.example", "values that are not host names (6)"}
    assert int(links["values that are not host names (6)"]["clicks"]) == 6
    js = sjson(root)
    assert js["link_domains"]["values_not_host_names"] == 6
    assert list(links)[-1] == "values that are not host names (6)"
    assert "are counted in one row and not shown" in smd(root)


@pytest.mark.parametrize("host,ok", [("evil.example", True), ("xn--bcher-kva.example", True), ("a_b.example.", True),
                                     ("[2001:db8::1]", True), ("[fe80::1%hansmuster]", False),
                                     ("evil.example/reset?u=x", False), ("evil.example hans", False),
                                     ("evil.example#x", False), ("evil.example%2f", False),
                                     ("b\\xfccher.example", False), ("user@evil.example", False)])
def test_is_host_name(host, ok):
    assert shareable.is_host_name(host) is ok


# ----- campaign keys -----------------------------------------------------------------------------------------------

def test_campaign_keys_are_keyed_with_a_secret_kept_in_the_case(tmp_path, capsys):
    # Analyst problem: the key was sha256(sender_key + '\n' + template)[:12], so a reader of the shareable JSON could
    # confirm a guess of a hidden small-organization sender domain, From local part and subject.
    rows = base_rows() + base_rows(TINY, 10) + [row(20 + i, f"synthetic-{i}@gmail.com", sender="ops@tinyfive.example",
                                                    subject="test") for i in range(3)]
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    secret_file = root / "analysis" / "valkyrie" / shareable.SECRET_FILE
    secret = secret_file.read_text().strip()
    assert len(secret) == 64 and oct(os.stat(secret_file).st_mode & 0o777) == "0o600"
    assert secret not in text_of(root)
    keys1 = {c["campaign_id"]: c["campaign_key"] for c in sjson(root)["campaigns"]["top"]}
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]
    with open(res / "campaigns.csv", newline="", encoding="utf-8") as f:
        full = {r["campaign_id"]: r for r in csv.DictReader(f)}
    for cid, key in keys1.items():
        r = full[cid]
        guess = hashlib.sha256(f"{r['sender_key']}\n{r['template']}".encode()).hexdigest()
        assert key not in (guess[:12], guess[:16], r["campaign_key"])
        assert key == hmac.new(bytes.fromhex(secret), r["template_key"].encode(), hashlib.sha256).hexdigest()[:12]
    # The same case gives the same keys in its next shareable report.
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    assert {c["campaign_id"]: c["campaign_key"] for c in sjson(root)["campaigns"]["top"]} == keys1
    assert main(["verify", str(root)]) == 0
    # A damaged secret refuses the report rather than silently starting new keys.
    secret_file.write_text("not a secret\n")
    capsys.readouterr()
    before = sorted(p.name for p in (root / "reports").iterdir())
    assert main(["sendgrid", "report", str(root), "--shareable"]) == 3
    assert "not a shareable campaign-key secret" in capsys.readouterr().err
    assert sorted(p.name for p in (root / "reports").iterdir()) == before


# ----- hosting platforms -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("domain,org", [
    ("contoso-payroll.onmicrosoft.com", "contoso-payroll.onmicrosoft.com"), ("www.phish-kit.github.io",
                                                                           "phish-kit.github.io"),
    ("evil-share.web.app", "evil-share.web.app"), ("x.y.acct.blob.core.windows.net", "acct.blob.core.windows.net"),
    ("w1.acct.workers.dev", "acct.workers.dev"), ("site.pages.dev", "site.pages.dev"),
    ("a1.herokuapp.com", "a1.herokuapp.com"), ("b2.azurewebsites.net", "b2.azurewebsites.net"),
    ("c3.netlify.app", "c3.netlify.app"), ("github.io", "github.io"),
    ("blob.core.windows.net", "blob.core.windows.net"),
    ("mail.acme.co.uk", "acme.co.uk"), ("eu.corp.example", "corp.example")])
def test_registrable_domains_keep_the_tenant_label_on_hosting_platforms(domain, org):
    assert knowledge.registrable_domain(domain)[0] == org
    if "github.io" in domain or "workers.dev" in domain:
        assert knowledge.registrable_domain(domain)[1] is False   # the registry suffix (io, dev) has one label


def test_sender_domains_on_hosting_platforms_stay_separate(tmp_path):
    froms = ["hr@contoso-payroll.onmicrosoft.com", "hr@fabrikam-invoices.onmicrosoft.com", "docs@evil-share.web.app",
             "alert@phish-kit.github.io", "alert@www.other-kit.github.io", "q@acct.blob.core.windows.net"]
    subjects = ["Payroll update", "Invoice overdue", "Shared document", "Account alert", "Security notice",
                "Storage full"]
    rows = base_rows() + [row(20 + i, f"synthetic-{i}@gmail.com", sender=f, subject=subjects[i])
                          for i, f in enumerate(froms)]
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    senders = {r["sender_domain"] for r in table(root, "sender_domains.csv")}
    assert {"contoso-payroll.onmicrosoft.com", "fabrikam-invoices.onmicrosoft.com", "evil-share.web.app",
            "phish-kit.github.io", "other-kit.github.io", "acct.blob.core.windows.net"} <= senders
    assert not senders & {"onmicrosoft.com", "github.io", "web.app", "windows.net"}
    camps = {c["sender_domain"] for c in sjson(root)["campaigns"]["top"]}
    assert {"contoso-payroll.onmicrosoft.com", "fabrikam-invoices.onmicrosoft.com"} <= camps


# ----- spelling variants and sectors of small organizations --------------------------------------------------------

def test_spellings_of_one_small_organization_count_once_and_sectors_fold_small_organizations(tmp_path):
    rows = base_rows() + base_rows(TINY, 10) + base_rows(
        ["a@smallco.example", "b@smallco。example", "c@bücher.example", "d@xn--bcher-kva.example"], 20)
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "enrich-export", str(root)]) in OK
    exp = sorted((root / "analysis" / "valkyrie" / "enrichment").glob("export-*"))[-1]
    with open(exp / "domains.csv", newline="", encoding="utf-8") as f:
        keys = [r["key"] for r in csv.DictReader(f)]
    sector = {"bigorg.example": "government", "tinyfive.example": "legal"}
    filled = exp / "filled"
    filled.mkdir(exist_ok=True)
    with open(filled / "domains-01.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["key", "organization", "description", "sector", "hq_country", "confidence", "notes"])
        for k in keys:
            s = sector.get(k, "financial services" if "smallco" in k else "religious organization"
                           if k.startswith("xn--") else "other")
            w.writerow([k, "", "", s, "", "low", ""])
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "test"]) == 0
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    js = sjson(root)
    orgs = {r["org_domain"]: r for r in js["organizations"]["top"]}
    assert orgs[shareable.FOLDED]["organizations"] == 3          # tinyfive, smallco, bücher: each once
    assert orgs[shareable.FOLDED]["recipients"] == 8
    sectors = {r["sector"]: r for r in js["enrichment"]["sectors"]}
    assert sectors["government"]["org_domains"] == 1
    assert sectors[shareable.FOLDED]["org_domains"] == 3
    assert not {"legal", "financial services", "religious organization", "other"} & set(sectors)
    low = text_of(root)
    for word in ("tinyfive", "smallco", "bcher", "bücher"):
        assert word not in low, word


# ----- digit pieces in link hosts ----------------------------------------------------------------------------------

def test_digit_pieces_of_a_clickers_local_part_do_not_mask_link_hosts(tmp_path):
    rows = base_rows() + [row(20, "anna-2@gmail.com", "click", url="https://secure-login2.example/a"),
                          row(21, "anna-3@gmail.com", "click", url="https://secure-login3.example/a"),
                          row(22, "tom.1985@gmail.com", "click", url="https://office1985.example/a"),
                          row(23, "anna-2@gmail.com", "click", url="https://anna-docs.evil.example/a")]
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    links = {r["url_domain"] for r in table(root, "link_domains.csv")}
    assert {"secure-login2.example", "secure-login3.example", "office1985.example"} <= links
    assert "<rcpt-name>-docs.evil.example" in links and "anna-docs.evil.example" not in links


# ----- section 13 --------------------------------------------------------------------------------------------------

def test_section_12_states_the_gate_count_and_when_recipient_masking_was_off_or_partial(tmp_path):
    root = make_case(tmp_path, base_rows(), name="on")
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    md = smd(root).split("## 13. Method")[1]
    assert "checked by the privacy gate for the 6 recipient address(es) of the case" in md
    assert sjson(root)["privacy"] == {"recipient_addresses_checked": 6, "evidence_without_recipient_column": [],
                                      "recipient_masking": "on"}

    no_email = ["E-mail" if h == "email" else h for h in HEADER]
    root = make_case(tmp_path, base_rows(), name="off", header=no_email)
    assert main(["sendgrid", "report", str(root), "--shareable", "--no-recipient-column"]) in OK
    md = smd(root).split("## 13. Method")[1]
    assert "Recipient masking was off" in md and "Every output was checked" not in md
    assert "are folded into" not in md
    assert sjson(root)["privacy"]["recipient_masking"] == "off"

    root = make_case(tmp_path, base_rows(), name="partial",
                     extra_files=[("second.csv", base_rows(["z@other.example"], 30), no_email)])
    assert main(["sendgrid", "report", str(root), "--shareable", "--no-recipient-column"]) in OK
    md = smd(root).split("## 13. Method")[1]
    assert "Recipient masking was partial" in md and "evidence 2 has no recipient (email) column" in md
    assert "for the 6 recipient address(es) of the other exports" in md and "Every output was checked" not in md
    js = sjson(root)
    assert js["privacy"]["recipient_masking"] == "partial" and js["privacy"]["evidence_without_recipient_column"] == [2]
