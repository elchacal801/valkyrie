"""Markdown, CSV and JSON output for the targeting analysis (see targeting.py). No recipient addresses."""

from pathlib import Path

from valkyrie_ir.sendgrid.report import _table, clean, code, defang, num, write_csv, write_query


def _pct(a, b) -> str:
    return f"{a / b:.1%}" if a is not None and b else "n/a"


def _n(v) -> str:
    return "n/a" if v is None else num(v)


def strip_for_json(tg: dict) -> dict:
    out = {}
    for k, v in tg.items():
        if k.endswith("_sql"):
            continue
        if isinstance(v, dict) and "rows" in v and "sql" in v:
            out[k] = {"total": v["total"], "top": v["rows"]}
        elif k == "enrichment" and v:
            out[k] = strip_for_json(v)
        else:
            out[k] = v
    return out


def write_outputs(case, con, tg: dict, res: Path) -> list[Path]:
    outs = [write_query(case, con, res / "recipient_domains_classified.csv", tg["domains_sql"])]
    for name in ("organisations", "countries", "mailbox_providers", "locales"):
        outs.append(write_query(case, con, res / f"{name}.csv", tg[name]["sql"]))
    if tg["mail_hosts"]:
        outs.append(write_query(case, con, res / "mail_hosts.csv", tg["mail_hosts"]["sql"]))
    outs.append(write_query(case, con, res / "campaigns.csv", tg["campaigns"]["sql"]))
    outs.append(write_query(case, con, res / "campaign_link_domains.csv", tg["campaign_link_domains_sql"]))
    outs.append(write_query(case, con, res / "campaign_hourly.csv", tg["campaign_hourly_sql"]))
    outs.append(write_csv(case, res / "domain_types.csv", tg["domain_types"]))
    outs.append(write_csv(case, res / "languages.csv", tg["languages"]))
    outs.append(write_csv(case, res / "scripts.csv", tg["scripts"]))
    tr = tg["trends"]
    if tr.get("earliest_sends") is not None:
        outs.append(write_csv(case, res / "earliest_sends.csv", tr["earliest_sends"]))
    if tr.get("repeat_recipients") is not None:
        outs.append(write_csv(case, res / "repeat_recipients_by_rank.csv", tr["repeat_recipients"]["top"]))
    en = tg.get("enrichment")
    if en:
        outs.append(write_query(case, con, res / "enriched_domains.csv", en["domains"]["sql"]))
        outs.append(write_query(case, con, res / "enriched_campaigns.csv", en["campaigns"]["sql"]))
        outs.append(write_csv(case, res / "sectors.csv", en["sectors"]))
        outs.append(write_csv(case, res / "intents.csv", en["intents"]))
    return outs


def render(tg: dict, top: int, section: int) -> list[str]:
    L: list[str] = []
    w = L.append
    ev = tg["evaluable"]
    w(f"## {section}. Targeting: who was sent to\n")
    w("Built offline from the recipient domains, subjects and senders in the exports. Domain types, countries and "
      f"mail hosting come from dated, hand-compiled tables (compiled {tg['knowledge_compiled']}) and from the MX "
      "host SendGrid recorded for deliveries; nothing was looked up online. They are heuristics, and every table says "
      "what its values rest on. Recipient addresses are not listed here: `valkyrie-ir sendgrid recipients CASE "
      "--include-personal-data` writes the full list to a restricted folder.\n")
    if not ev["recipients"]:
        w("Not evaluable: the exports have no recipient (email) column.\n")
        return L
    c = tg["trends"]["concentration"]
    q = tg["trends"].get("list_quality")
    pz = tg["trends"]["personalisation"]
    camps = tg["campaigns"]
    bullets = [
        f"Recipients: {num(c['recipients'])} distinct addresses in "
        f"{num(sum(r['domains'] for r in tg['domain_types']))} domains; {_pct(c['mailbox_recipients'], c['recipients'])} "
        f"at consumer or ISP mailbox domains and {_pct(c['organisation_recipients'], c['recipients'])} at "
        f"organisation, education, government or other domains. The 10 largest domains hold "
        f"{_pct(c['top10_domains_recipients'], c['recipients'])} of recipients.",
    ]
    if q:
        bullets.append(
            f"Outcomes per recipient: {num(q['recipients_delivered'])} delivered, "
            f"{num(q['recipients_bounced_or_blocked'])} bounced or blocked "
            f"({_pct(q['recipients_bounced_or_blocked'], q['recipients_processed'])} of recipients with a send), "
            f"{num(q['recipients_dropped'])} dropped, {num(q['recipients_engaged'])} opened or clicked, "
            f"{num(q['recipients_reported_spam'])} reported spam. A high bounce share suggests a scraped or bought "
            f"list.")
    if pz["units"]:
        bullets.append(
            f"Personalisation: {num(pz['personalised'])} of {num(pz['units'])} messages "
            f"({_pct(pz['personalised'], pz['units'])}) had a subject naming the recipient's address, domain, "
            f"organisation, mailbox or first name; {num(pz['sender_in_recipient_domain'])} used a From address in the "
            f"recipient's own domain (impersonating the recipient's organisation), and "
            f"{num(pz['sender_is_recipient'])} used the recipient's own address as From.")
    if ev["campaigns"]:
        bullets.append(f"Campaigns (heuristic grouping, below): {num(camps['total'])}.")
    langs = [r for r in tg["languages"] if r["lang"] != "und"]
    if langs:
        bullets.append("Subject languages (heuristic): " + ", ".join(
            f"{r['language']} {_n(r['processed'])} sends" for r in langs[:8]) + ".")
    L += [f"- {b}" for b in bullets]
    w("")

    w(f"### {section}.1 Recipient domain types\n")
    w("Type comes from the domain alone: a known consumer or ISP mailbox domain, or a registry suffix such as .edu, "
      ".ac.uk, .gov, .gob.es or .mil. Everything else is 'organisation or other'.\n")
    L += _table(["Type", "Domains", "Recipients", "Processed", "Delivered", "Bounced/blocked", "Dropped", "Opened",
                 "Clicked"],
                [[r["domain_type"], num(r["domains"]), num(r["recipients"]), _n(r["processed"]), _n(r["delivered"]),
                  _n(r["bounced_or_blocked"]), _n(r["dropped"]), _n(r["openers"]), _n(r["clickers"])]
                 for r in tg["domain_types"]] or [["none", "", "", "", "", "", "", "", ""]])
    w("")

    org = tg["organisations"]
    w(f"### {section}.2 Organisations targeted\n")
    w(f"Organisation domains (subdomains folded into the registrable domain, heuristically), excluding consumer and "
      f"ISP mailbox domains, by recipients. Showing {min(top, len(org['rows'])):,} of {org['total']:,}; all are in "
      f"`organisations.csv`. 'Opened' and 'Clicked' count recipients. Mail host is the provider of the MX host "
      f"SendGrid delivered to (for an organisation, Google means Google Workspace and Microsoft 365 means Exchange "
      f"Online).\n")
    if org["rows"]:
        L += _table(["Domain", "Type", "Subdomains", "Recipients", "Processed", "Delivered", "Bounced/blocked",
                     "Opened", "Clicked", "Country (basis)", "Mail host"],
                    [[defang(r["org_domain"]), r["domain_type"], num(r["domains"]), num(r["recipients"]),
                      _n(r["processed"]), _n(r["delivered"]), _n(r["bounced_or_blocked"]), _n(r["openers"]),
                      _n(r["clickers"]), f"{r['country'] or 'unknown'} ({r['country_basis']})",
                      clean(r["mail_host"] or "not recorded", 60)] for r in org["rows"][:top]])
        w("")

    mp = tg["mailbox_providers"]
    if mp["rows"]:
        w(f"### {section}.3 Consumer and ISP mailbox providers\n")
        w(f"Showing {min(top, len(mp['rows'])):,} of {mp['total']:,}.\n")
        L += _table(["Provider", "Kind", "Domains", "Recipients", "Processed", "Delivered"],
                    [[clean(r["provider"], 60), r["kind"], num(r["domains"]), num(r["recipients"]), _n(r["processed"]),
                      _n(r["delivered"])] for r in mp["rows"][:top]])
        w("")

    co = tg["countries"]
    w(f"### {section}.4 Countries (inferred from recipient domains)\n")
    w("Basis: a country-code TLD (.de, .co.uk), the home country of a national mailbox provider (web.de, mail.ru), "
      "or a US-restricted TLD (.gov, .mil). Generic TLDs (.com, .org), international providers (gmail.com) and "
      "ccTLDs widely sold for generic use (.io, .co, .me) give no country. A domain's country is where its registry "
      "or provider is, not where the recipient lives.\n")
    w(f"Showing {min(top, len(co['rows'])):,} of {co['total']:,} rows.\n")
    L += _table(["Country", "Basis", "Domains", "Recipients", "Processed", "Delivered", "Clicked"],
                [[clean(r["country"], 60), r["basis"], num(r["domains"]), num(r["recipients"]), _n(r["processed"]),
                  _n(r["delivered"]), _n(r["clickers"])] for r in co["rows"][:top]] or [["none", "", "", "", "", "", ""]])
    w("")

    if tg["mail_hosts"]:
        mh = tg["mail_hosts"]
        w(f"### {section}.5 Mail hosting (from recorded MX hosts)\n")
        w(f"Provider of the most common MX host recorded per recipient domain. Showing {min(top, len(mh['rows'])):,} "
          f"of {mh['total']:,}.\n")
        L += _table(["Mail host", "Domains", "Recipients", "Delivered"],
                    [[clean(r["mail_host"], 60), num(r["domains"]), num(r["recipients"]), _n(r["delivered"])]
                     for r in mh["rows"][:top]])
        w("")

    w(f"### {section}.6 Campaigns\n")
    if not ev["campaigns"]:
        w("Not evaluable: the exports have neither a subject nor a From column.\n")
    else:
        w("A campaign here is the set of messages with the same From address and the same subject after "
          "normalisation: addresses become `<email>`, the recipient's own domain, organisation name, mailbox name "
          "and first name become placeholders, and numbers become `#`. It is a heuristic grouping, not a SendGrid "
          "object. IDs are numbered by first send. Language is a heuristic guess from the most common subject "
          f"(confidence in brackets). Showing {min(top, len(camps['rows'])):,} of {camps['total']:,} by sends; all "
          f"are in `campaigns.csv`, with per-hour volumes in `campaign_hourly.csv` and clicked link domains in "
          f"`campaign_link_domains.csv`.\n")
        L += _table(["ID", "From", "Subject template", "Language", "Processed", "Recipients", "Domains", "Delivered",
                     "Bounced/blocked", "Opened", "Clicked", "Personalised", "First send (UTC)", "Last send (UTC)",
                     "Sends/min"],
                    [[r["campaign_id"], code(r["sender"], 60), code(r["template"], 90),
                      f"{clean(r['language'] or r['lang'], 30)} ({r['lang_confidence']})", _n(r["processed"]),
                      num(r["recipients"]), num(r["recipient_domains"]), _n(r["delivered"]),
                      _n(r["bounced_or_blocked"]), _n(r["openers"]), _n(r["clickers"]),
                      _pct(r["personalised_units"], r["units"]), r["first_processed_utc"] or "",
                      r["last_processed_utc"] or "", "" if r["processed_per_minute"] is None
                      else f"{r['processed_per_minute']:,}"] for r in camps["rows"][:top]] or [["none"] + [""] * 14])
        w("")

    w(f"### {section}.7 Languages, scripts and locales\n")
    w("Script is exact (from Unicode character names). Language is a heuristic from script-specific letters, common "
      "words and diacritics; short subjects are often 'undetermined'. Model-assisted translation is described in "
      "the SendGrid triage guide.\n")
    L += _table(["Language", "Code", "Campaigns", "Processed", "Recipients", "Confidence"],
                [[clean(r["language"] or r["lang"], 40), r["lang"], num(r["campaigns"]), _n(r["processed"]),
                  num(r["recipients"]), r["confidence"]] for r in tg["languages"]] or [["none", "", "", "", "", ""]])
    w("")
    L += _table(["Script", "Campaigns", "Processed"],
                [[clean(r["script"], 60), num(r["campaigns"]), _n(r["processed"])] for r in tg["scripts"]]
                or [["none", "", ""]])
    w("")
    lo = tg["locales"]
    w(f"Language by recipient country (locale targeting). Showing {min(top, len(lo['rows'])):,} of {lo['total']:,}; "
      f"all are in `locales.csv`.\n")
    L += _table(["Language", "Country", "Recipients", "Processed"],
                [[clean(r["language"] or r["lang"], 40), clean(r["country"], 60), num(r["recipients"]),
                  _n(r["processed"])] for r in lo["rows"][:top]] or [["none", "", "", ""]])
    w("")

    tr = tg["trends"]
    w(f"### {section}.8 Trends\n")
    rr = tr.get("repeat_recipients")
    if rr:
        w(f"- Repeat sends: {num(rr['recipients_sent_more_than_once'])} recipients were sent more than once; the most "
          f"to one recipient was {num(rr['max_sends_to_one_recipient'])}. Addresses sent to many times can be the "
          f"sender's own monitoring or test inboxes; their domains are below and the addresses are in the restricted "
          f"export.")
    es = tr.get("earliest_sends")
    if es:
        w(f"- The earliest sends often go to the sender's own test addresses. The first {len(es):,} 'processed' "
          f"events:\n")
        L += _table(["Time (UTC)", "Recipient domain", "Type", "Campaign", "Originating IP", "Record"],
                    [[r["ts_utc"], defang(r["domain"]), r["domain_type"] or "", r["campaign_id"],
                      code(r["originating_ip"] or "", 45), f"`{r['record_id'][:16]}…`"] for r in es])
        w("")
    if rr and rr["top"]:
        w("Recipients sent the most messages (domain only; rank 1 = most):\n")
        L += _table(["Rank", "Domain", "Type", "Sends", "Campaigns", "First send (UTC)"],
                    [[num(r["rank"]), defang(r["domain"]), r["domain_type"] or "", num(r["processed"]),
                      num(r["campaigns"]), r["first_utc"] or ""] for r in rr["top"]])
        w("")
    return L


def render_enrichment(en: dict | None, top: int, section: int) -> list[str]:
    L: list[str] = []
    w = L.append
    w(f"## {section}. Model-assisted enrichment (model-generated, unverified)\n")
    if not en:
        w("No enrichment has been imported. `valkyrie-ir sendgrid enrich-export CASE` writes the questions "
          "(organisation domains and campaign subjects, no recipient addresses). `valkyrie-ir sendgrid enrich-run` "
          "answers them with a model API or a local model and imports the answers; answers filled by the Claude "
          "Code skill `sendgrid-enrich` or by an analyst are brought in with `valkyrie-ir sendgrid enrich-import`. "
          "See docs/sendgrid-triage.md.\n")
        return L
    w("**Everything in this section was written by a language model or a person outside valkyrie-ir and has not "
      "been verified.** Use it as context for the analyst, not as evidence. Each value carries the import it came "
      "from; the answer files are hashed in the audit log.\n")
    L += _table(["Import", "Imported (UTC)", "Filled by", "Answer files (SHA-256)"],
                [[num(i["import_id"]), i["imported_utc"], code(i["enriched_by"], 120),
                  "<br>".join(f"{code(Path(f['path']).name, 60)} `{f['sha256'][:16]}…`" for f in i["files"])]
                 for i in en["imports"]])
    w("")
    cv = en["coverage"]
    w(f"- Coverage: {num(cv['org_domains_enriched'])} of {num(cv['org_domains'])} organisation domains "
      f"({_pct(cv['org_recipients_enriched'], cv['org_recipients'])} of their recipients); "
      f"{num(cv['campaigns_enriched'])} of {num(cv['campaigns'])} campaigns "
      f"({_pct(cv['processed_enriched'], cv['processed'])} of sends).\n")
    w(f"### {section}.1 Sectors\n")
    L += _table(["Sector", "Organisation domains", "Recipients", "Processed", "Clicked"],
                [[clean(r["sector"], 80), num(r["org_domains"]), num(r["recipients"]), _n(r["processed"]),
                  _n(r["clickers"])] for r in en["sectors"]] or [["none", "", "", "", ""]])
    w("")
    d = en["domains"]
    w(f"### {section}.2 Organisations\n")
    w(f"Showing {min(top, len(d['rows'])):,} of {d['total']:,} enriched organisation domains by recipients; all are "
      f"in `enriched_domains.csv`.\n")
    L += _table(["Domain", "Recipients", "Organisation", "Sector", "HQ country", "Confidence", "Description"],
                [[defang(r["org_domain"]), num(r["recipients"]), code(r["organisation"], 80),
                  clean(r["sector"], 60), clean(r["hq_country"], 60), r["confidence"] or "",
                  code(r["description"], 200)] for r in d["rows"][:top]] or [["none", "", "", "", "", "", ""]])
    w("")
    w(f"### {section}.3 Intent\n")
    L += _table(["Intent", "Campaigns", "Processed"],
                [[clean(r["intent"], 60), num(r["campaigns"]), _n(r["processed"])] for r in en["intents"]]
                or [["none", "", ""]])
    w("")
    c = en["campaigns"]
    w(f"### {section}.4 Campaign subjects, translated\n")
    w(f"Showing {min(top, len(c['rows'])):,} of {c['total']:,} enriched campaigns by sends; all are in "
      f"`enriched_campaigns.csv`.\n")
    L += _table(["Campaign", "Processed", "Language", "Subject (example)", "English", "Intent", "Impersonates",
                 "Theme", "Confidence"],
                [[r["campaign_id"], _n(r["processed"]), clean(r["language"], 40), code(r["example_subject"], 100),
                  code(r["translation_en"], 140), clean(r["intent"], 40), code(r["impersonated_brand"], 60),
                  code(r["theme"], 60), r["confidence"] or ""] for r in c["rows"][:top]]
                or [["none", "", "", "", "", "", "", "", ""]])
    w("")
    return L
