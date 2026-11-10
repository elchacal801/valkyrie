"""Tests for the problems an independent check found in the shareable SendGrid report after the second re-check: time
that grew with the cube of the pieces of a label, recipient addresses written in hex or base64 in a domain label,
small organizations with an IDNA deviation character ('ß'), look-alike, split, suffix-position and one-label forms of
a small organization, one organization counted in several sector rows, free text in From domains, the unit of the
statistics comparison, and repeated flags in a merged link-domain row.

Every input is SYNTHETIC and built inline: activity rows in the documented Email Activity column order, a Stats API
reply in its documented layout, reserved .example domains, made-up names, and enrichment answers written by the
test. Nothing here is a capture of real SendGrid output.
"""

import base64
import csv
import json
import time
from pathlib import Path

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import privacy, shareable  # noqa: E402

HEADER = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "credential_id", "subject", "from",
          "email", "asm_group_id", "template_id", "originating_ip", "reason", "outbound_ip", "outbound_ip_type", "mx",
          "attempt", "url", "category", "useragent", "subuser"]
T0 = 1759795200  # 2025-10-07T00:00:00Z
OK = (0, 1)
BIG = [f"{x}@bigcorp.example" for x in ("karin.moreno", "ab.cd", "ef.gh", "ij.kl", "mn.op", "qr.st", "uv.wx", "yz.ab")]
TINY = [f"{x}@tinyfive.example" for x in ("anna.berg", "jonas.keller", "lea.wolf", "info")]
SENDER = "it@brand-mailer.example"


def row(n, email, event="processed", sender=SENDER, subject="Your parcel is waiting", url=""):
    """One SYNTHETIC activity row."""
    return [str(T0 + 20 * n), f"m{n:06d}.f.0", event, "", f"req{n:06d}", "", subject, sender, email, "", "",
            "203.0.113.50" if event == "processed" else "", "", "", "", "", "", url, "", "", ""]


def base_rows(emails=BIG, start=0):
    return [row(start + i, e) for i, e in enumerate(emails)]


def make_case(tmp_path, rows, name="case", stats=None) -> Path:
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    p = root / "evidence" / "export.csv"
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(HEADER)
        w.writerows(rows)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--requested-start",
                 "2025-10-07T00:00:00Z", "--requested-end", "2025-10-07T01:00:00Z", "--filter", "k"]) in OK
    if stats is not None:
        s = root / "evidence" / "stats.json"
        s.write_text(json.dumps(stats), encoding="utf-8")
        assert main(["intake", str(root), str(s), "--source", "sendgrid-stats-json"]) in OK
    return root


def shareable_files(root: Path) -> list[Path]:
    out = sorted((root / "reports").glob("sendgrid-shareable-*"))
    for d in sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-shareable-*")):
        out += sorted(d.rglob("*"))
    return [p for p in out if p.is_file()]


def all_outputs(root: Path) -> str:
    out = sorted((root / "reports").glob("*"))
    out += sorted(p for p in (root / "analysis" / "valkyrie" / "results").rglob("*") if p.is_file())
    return "\n".join(p.read_text(encoding="utf-8") for p in out).lower()


def text_of(root: Path) -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in shareable_files(root)).lower()


def sjson(root: Path) -> dict:
    return json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text(encoding="utf-8"))


def smd(root: Path) -> str:
    return sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text(encoding="utf-8")


def table(root: Path, name: str) -> list[dict]:
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-shareable-*"))[-1]
    with open(res / name, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


# ----- time linear in the pieces of a label ------------------------------------------------------------------------

def test_small_organization_masking_takes_linear_time_in_the_pieces_of_a_label():
    # Analyst problem: a host of 1,600 '-'-separated pieces took 114 s in SmallOrgs._label (cubic), 2,000 pieces
    # stalled 'report --shareable' for 267 s.
    so = shareable.SmallOrgs(["tinyfive.example", "smallbiz.co.uk"])
    for n in (2_000, 8_000):
        host = "-".join(["a"] * n) + ".evil.example"
        t = time.perf_counter()
        assert so.mask(host)[0] == host
        assert so._label("-".join(["a"] * n)) is None
        assert time.perf_counter() - t < 1.0, n
    t = time.perf_counter()
    assert so.mask("-".join(["tiny"] * 4000) + "-tinyfive.evil.example")[0].endswith(
        f"-{shareable.SMALL_LABEL}.evil.example")
    assert time.perf_counter() - t < 1.0


@pytest.mark.parametrize("host,ok", [("a" * 63 + ".example", True), ("a" * 64 + ".example", False),
                                     (".".join(["a" * 50] * 5) + ".example", False),
                                     (".".join(["a" * 50] * 4) + ".example.", True)])
def test_host_names_keep_to_the_dns_limits(host, ok):
    assert shareable.is_host_name(host) is ok


def test_a_link_host_or_from_domain_of_thousands_of_pieces_is_not_a_host_or_domain_name(tmp_path):
    host = "-".join(["a"] * 2000) + ".evil.example"
    rows = base_rows() + base_rows(TINY, 10) + [row(20, "synthetic-1@gmail.com"),
                                                row(21, "synthetic-1@gmail.com", "click", url=f"https://{host}/x"),
                                                row(22, "synthetic-2@gmail.com", sender=f"hr@{host}")]
    root = make_case(tmp_path, rows)
    t = time.perf_counter()
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    assert time.perf_counter() - t < 60
    links = {r["url_domain"] for r in table(root, "link_domains.csv")}
    assert links == {"values that are not host names (1)"}
    senders = {r["sender_domain"] for r in table(root, "sender_domains.csv")}
    assert "values that are not domain names (1)" in senders
    assert "a-a-a-a" not in text_of(root)


# ----- addresses in hex or base64 in a domain label ----------------------------------------------------------------

ADDR = "karin.moreno@bigcorp.example"
HEX = ADDR.encode().hex()
B64 = base64.b64encode(ADDR.encode()).decode().rstrip("=")


@pytest.mark.parametrize("label", [HEX, HEX.upper(), "z" + HEX, B64, B64.lower(), "login-" + B64.lower(),
                                   base64.urlsafe_b64encode(b"u=" + ADDR.encode()).decode().rstrip("=").lower(),
                                   base64.b64encode(b"jo@harbourline.example").decode().rstrip("=").lower()])
def test_encoded_address_reads_hex_and_base64_in_any_letter_case(label):
    assert privacy.encoded_address(label)


@pytest.mark.parametrize("label", ["securelogininformationcenter", "account-verification-portal", "login",
                                   "deadbeefcafebabe0123", "6b6172696e2e6d6f72656e6f", "office365-sharepoint-docs",
                                   base64.b64encode(b"karin.moreno bigcorp").decode().rstrip("=").lower()])
def test_encoded_address_leaves_words_and_text_without_an_address(label):
    assert not privacy.encoded_address(label)


def test_an_encoding_split_over_labels_is_masked_as_one():
    long_addr = "dr.karin.moreno-castellanos@bigcorp-holdings.example"
    h = long_addr.encode().hex()
    assert len(h) > 63
    assert privacy.mask_encoded_labels(f"{h[:60]}.{h[60:]}.evil.example", 1) == "<email>.evil.example"
    b = base64.b64encode(long_addr.encode()).decode().rstrip("=").lower()
    assert privacy.mask_encoded_labels(f"cdn.{b[:30]}.{b[30:]}.evil.example", 1) == "cdn.<email>.evil.example"
    assert privacy.mask_encoded_labels("www.securelogin.office-portal.evil.example", 1) == \
        "www.securelogin.office-portal.evil.example"


@pytest.mark.parametrize("addr", ["ingrid.lindqvist96675@orange.fr", "maria.lindqvist12@org01234lindqvist.example",
                                  "dr.karin.moreno-castellanos-garcia@bigcorp-holdings.example"])
@pytest.mark.parametrize("size", [60, 40, 32])
@pytest.mark.parametrize("prefix", ["", "cdn.", "login-portal."])
def test_an_encoding_split_into_labels_of_one_length_is_masked_whole(addr, size, prefix):
    # Found at 1M rows: hex split into 60-character labels left a last label of 2 digits ('72', the 'r' of '.fr')
    # unread, so the address was shown, and left the tail of a longer one ('616d706c65', 'ample') after <email>.
    for enc in (addr.encode().hex(), base64.b64encode(addr.encode()).decode().rstrip("=").lower()):
        host = prefix + ".".join(enc[i:i + size] for i in range(0, len(enc), size)) + ".track.example"
        assert privacy.mask_encoded_labels(host, 1) == prefix + "<email>.track.example", host


def test_recipient_addresses_in_hex_or_base64_in_link_hosts_and_from_domains_never_reach_a_report(tmp_path):
    # Analyst problem: the hex and the lower-cased base64 of karin.moreno@bigcorp.example as a link-host label were
    # shown in both reports, and the gate did not refuse them.
    rows = base_rows() + [row(20, "synthetic-1@gmail.com"),
                          row(21, "synthetic-1@gmail.com", "click", url=f"https://{HEX}.evil20.example/x"),
                          row(22, "synthetic-1@gmail.com", "click", url=f"https://{B64.lower()}.evil19.example/x"),
                          row(23, "synthetic-2@gmail.com", sender=f"hr@{B64.lower()}.evil18.example")]
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    low = all_outputs(root)
    for enc in (HEX, B64.lower(), "6b6172696e", "a2fyaw4u"):
        assert enc not in low, enc
    links = {r["url_domain"]: r for r in table(root, "link_domains.csv")}
    assert {"<email>.evil20.example", "<email>.evil19.example"} <= set(links)
    assert links["<email>.evil20.example"]["idn_flags"] == "recipient details masked"
    assert "evil18.example" in {r["sender_domain"] for r in table(root, "sender_domains.csv")}
    assert main(["verify", str(root)]) == 0


# ----- IDNA deviation characters -----------------------------------------------------------------------------------

@pytest.mark.parametrize("a,b", [("großbau.example", "xn--grobau-dta.example"),
                                 ("GROSSBAU.example", "xn--grobau-dta.example."),
                                 ("[xn--grobau-dta.example]", "grossbau.example"),
                                 ("ςigma.example", "σigma.example"), ("a\u200dbc.example", "abc.example")])
def test_canonical_org_maps_idna_deviation_characters_to_one_spelling(a, b):
    assert shareable.canonical_org(a) == shareable.canonical_org(b)


def test_idna_unicode_decodes_labels_that_idna_2003_does_not_take_back():
    assert privacy.idna_unicode("xn--login-grobau-t9a.evil.example") == "login-großbau.evil.example"
    assert privacy.idna_unicode("xn--bcher-kva.example") == "bücher.example"
    assert privacy.idna_unicode("xn--9.example") == "xn--9.example"
    # punycode that decodes to control characters, or does not encode back to the label, stays as written
    assert privacy.idna_unicode("xn--abc.example") == "xn--abc.example"
    assert privacy.punycode_label("XN--GROBAU-DTA").lower() == "großbau"


def test_a_small_organization_with_a_sharp_s_is_folded_in_both_spellings(tmp_path):
    # Analyst problem: recipients at xn--grobau-dta.example (IDNA 2008 form of großbau.example) were folded, but
    # links and From addresses written großbau.example showed 'grossbau.example' and 'login-grossbau.evil.example'.
    small = [f"{x}@xn--grobau-dta.example" for x in ("anna.berg", "jonas.keller", "lea.wolf", "info")]
    rows = base_rows() + base_rows(small, 10)
    n = 20
    for u in ("https://großbau.example/x", "https://www.großbau.example/x", "https://login-großbau.evil.example/x",
              "https://xn--login-grobau-t9a.evil.example/x", "https://xn--grobau-dta.example/y"):
        rows.append(row(n, "synthetic-1@gmail.com", "click", url=u))
        n += 1
    rows.append(row(n, "synthetic-2@gmail.com", sender="hr@großbau.example"))
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    low = text_of(root)
    for word in ("gross", "grob", "großbau"):
        assert word not in low, word
    links = {r["url_domain"]: r for r in table(root, "link_domains.csv")}
    assert int(links[shareable.SMALL_SENDER]["raw_forms"]) == 3
    assert int(links[f"login-{shareable.SMALL_LABEL}.evil.example"]["raw_forms"]) == 2
    assert shareable.SMALL_SENDER in {r["sender_domain"] for r in table(root, "sender_domains.csv")}


# ----- look-alike, split, suffix-position and one-label forms ------------------------------------------------------

def test_small_organization_masking_reads_look_alike_digits_split_labels_and_the_suffix():
    so = shareable.SmallOrgs(["tinyfive.example"])
    label = shareable.SMALL_LABEL
    cases = {
        "tinyf1ve.evil.example": f"{label}.evil.example", "tinyfiv3.evil.example": f"{label}.evil.example",
        "t1nyf1v3-login.evil.example": f"{label}-login.evil.example", "tlnyfive.com": f"{label}.com",
        "tiny.five.evil.example": f"{label}.evil.example", "tinyfive": label, "tinyfive-example": label,
        "intranet.tinyfive": f"intranet.{label}", "evil.tinyfive-login": f"evil.{label}-login",
        "tiny.evil.example": "tiny.evil.example", "five.example": "five.example", "evil.shop": "evil.shop",
    }
    for host, want in cases.items():
        assert so.mask(host)[0] == want, host


def test_typo_split_and_suffix_forms_of_a_small_organization_are_hidden(tmp_path):
    rows = base_rows() + base_rows(TINY, 10)
    n = 30
    for u in ("tinyf1ve.evil.example", "tinyfiv3.evil.example", "tiny.five.evil.example", "tinyfive",
              "tinyfive-example", "intranet.tinyfive"):
        rows.append(row(n, TINY[0], "click", url=f"https://{u}/x"))
        rows.append(row(n + 1, "synthetic-1@gmail.com", "click", url=f"https://{u}/x"))
        n += 2
    for s in ("hr@tinyf1ve.com", "hr@tinyfive", "hr@tinyfive .example"):
        rows.append(row(n, "synthetic-2@gmail.com", sender=s))
        n += 1
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    low = text_of(root)
    for word in ("tinyf", "tiny.five", "tiny[.]five", "tinyfiv3"):
        assert word not in low, word
    label = shareable.SMALL_LABEL
    assert {r["url_domain"] for r in table(root, "link_domains.csv")} == {
        f"{label}.evil.example", label, f"intranet.{label}"}
    senders = {r["sender_domain"]: r for r in table(root, "sender_domains.csv")}
    assert set(senders) == {"brand-mailer.example", f"{label}.com", "values that are not domain names (1)"}


# ----- one sector per organization ---------------------------------------------------------------------------------

def test_each_organization_is_counted_once_in_the_sector_table(tmp_path):
    # Analyst problem: bigorg.example and bigorg。example were answered with different sectors, and the sectors
    # table counted the organization in both rows (5 organizations for 3).
    emails = ([f"u{i}@bigorg.example" for i in range(5)] + ["v1@bigorg。example"]
              + [f"w{i}@xn--bcher-kva.example" for i in range(3)] + ["x1@bücher.example", "x2@bücher.example"]
              + [f"y{i}@bigcorp.example" for i in range(6)])
    root = make_case(tmp_path, base_rows(emails))
    assert main(["sendgrid", "enrich-export", str(root)]) in OK
    exp = sorted((root / "analysis" / "valkyrie" / "enrichment").glob("export-*"))[-1]
    with open(exp / "domains.csv", newline="", encoding="utf-8") as f:
        keys = [r["key"] for r in csv.DictReader(f)]
    assert {"bigorg.example", "bigorg。example", "xn--bcher-kva.example", "bücher.example"} <= set(keys)
    sector = {"bigorg.example": "government", "bigorg。example": "legal", "xn--bcher-kva.example": "education",
              "bücher.example": "healthcare", "bigcorp.example": "technology"}
    (exp / "filled").mkdir(exist_ok=True)
    with open(exp / "filled" / "domains-01.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["key", "organization", "description", "sector", "hq_country", "confidence", "notes"])
        for k in keys:
            w.writerow([k, "", "", sector.get(k, "other"), "", "low", ""])
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "test"]) == 0
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    orgs = {r["org_domain"]: r for r in table(root, "organizations.csv")}
    assert {k: v["sector"] for k, v in orgs.items()} == {"bigorg.example": "government",
                                                         "xn--bcher-kva.example": "education",
                                                         "bigcorp.example": "technology"}
    sectors = {r["sector"]: r for r in table(root, "sectors.csv")}
    assert set(sectors) == {"government", "education", "technology"}
    assert sum(int(r["org_domains"]) for r in sectors.values()) == 3
    assert int(sectors["government"]["recipients"]) == 6 and int(sectors["education"]["recipients"]) == 5


# ----- free text in From domains -----------------------------------------------------------------------------------

FREE = ["x@evil.example/reset?user=hans.muster", "x@evil3.example#hans-muster", "x@evil5.example?u=hans",
        "x@evil7.example%20hans%20muster", "x@evil9.example&hans=muster", "x@hans muster.example"]


def test_from_domains_that_are_not_domain_names_are_counted_in_one_row_and_never_shown(tmp_path):
    rows = base_rows() + [row(20 + i, "synthetic-2@gmail.com", sender=s, subject=f"Notice {i}")
                          for i, s in enumerate(FREE)]
    rows.append(row(40, "synthetic-3@gmail.com", sender=FREE[0], subject="Quarterly statement ready"))
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    low = text_of(root)
    for word in ("hans", "muster", "reset", "evil3", "evil5", "evil7", "evil9", "%20"):
        assert word not in low, word
    senders = table(root, "sender_domains.csv")
    assert [r["sender_domain"] for r in senders] == ["brand-mailer.example", "values that are not domain names (6)"]
    assert int(senders[-1]["records"]) == 7
    js = sjson(root)
    assert js["sender_domains"]["values_not_domain_names"] == 6
    camps = {c["sender_domain"] for c in js["campaigns"]["top"]}
    assert shareable.NOT_DOMAIN in camps and not any(c.startswith("values that") for c in camps)
    assert "From domain value(s) that are not domain names" in smd(root)
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("domain,ok", [("evil.example", True), ("bücher.example", True), ("tinyfive", False),
                                       ("evil.example/reset?u=x", False), ("hans muster.example", False),
                                       ("evil.example&x=y", False), ("[evil.example]", False),
                                       ("a" * 64 + ".example", False)])
def test_is_domain_name(domain, ok):
    assert shareable.is_domain_name(domain) is ok


# ----- the statistics comparison names its unit --------------------------------------------------------------------

def test_the_statistics_comparison_says_what_the_minutes_with_sends_count(tmp_path):
    stats = [{"date": "2025-10-07", "stats": [{"metrics": {"processed": 120, "requests": 120, "delivered": 100}}]}]
    root = make_case(tmp_path, base_rows(), stats=stats)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    rec = sjson(root)["stats_reconciliation"]
    assert rec and all(r["comparison"].endswith(" of them") for r in rec if r["comparison"].startswith("exports"))
    assert "have send events in 3 of them" in rec[0]["comparison"]
    assert "have send events in 3 of them" in smd(root)


# ----- flags of a merged link-domain row ---------------------------------------------------------------------------

def test_each_flag_of_a_merged_link_domain_row_is_named_once(tmp_path):
    rows = base_rows() + base_rows(TINY, 10)
    for i, u in enumerate(("tinyfive.evil.example", "tinyfive-example.evil.example", "tinyfivé.evil.example",
                           "tinyfivе.evil.example")):   # the last 'е' is Cyrillic
        rows.append(row(30 + i, TINY[0], "click", url=f"https://{u}/x"))
    root = make_case(tmp_path, rows)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    links = {r["url_domain"]: r for r in table(root, "link_domains.csv")}
    flags = links[f"{shareable.SMALL_LABEL}.evil.example"]["idn_flags"].split("; ")
    assert len(flags) == len(set(flags))
    assert set(flags) == {"IDN", "mixed scripts in one label (CYRILLIC+LATIN)", "recipient organization masked"}
    assert "[truncated]" not in smd(root)
