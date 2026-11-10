"""Markdown, CSV and JSON output for the targeting analysis (see targeting.py). No recipient addresses.

Counts that need the event column are 'n/a' when none of a row's records has one, and are marked '≥' (a lower bound)
when some of them come from exports without the column; the CSV tables carry ``records_without_event`` for the same
purpose.
"""

from pathlib import Path

from valkyrie_ir.sendgrid.analyze import RCPT_MASK
from valkyrie_ir.sendgrid.report import _table, clean, code, defang, num, write_csv, write_query

_MD_SPECIAL = str.maketrans({c: "\\" + c for c in "\\`*_[]<>|#"})


def _pct(a, b) -> str:
    return f"{a / b:.1%}" if a is not None and b else "n/a"


def _n(v) -> str:
    return "n/a" if v is None else num(v)


def _lb(v, r: dict) -> str:
    """An event-based count: n/a when it cannot be computed, '≥ N' when it is a lower bound."""
    if v is None:
        return "n/a"
    return ("≥ " if r.get("records_without_event") else "") + num(v)


def _esc(s, limit: int = 160) -> str:
    """Plain Markdown text built from evidence values: control characters removed, Markdown syntax escaped."""
    return clean(s, limit).translate(_MD_SPECIAL)


_PARTIAL = {
    "event": "event-based counts cover the other exports only: ≥ marks a lower bound (the row also holds records "
             "without an event) and n/a a count none of the row's records allows",
    "mx": "domains seen only there have mail host 'not in this export'",
    "message_id": "its records are counted as messages per 'processed' record (per record without an event column)",
    "email": "its records have no recipient and are left out of recipient counts",
    "subject": "its records have no subject",
    "from_addr": "its records have no From address",
    "originating_ip": "originating IP counts cover the other exports only (lower bounds)",
    "url": "link-domain counts cover the other exports only (lower bounds)",
    "template_id": "template ID counts cover the other exports only (lower bounds)",
}


def _partial(tg: dict, *fields) -> str:
    p = tg.get("partial") or {}
    notes = [f"{f} is missing from evidence {', '.join(map(str, p[f]))}, so {_PARTIAL[f]}" for f in fields
             if f in p]
    return f" Note: {'; '.join(notes)}." if notes else ""


def _strip_sql(v):
    if isinstance(v, dict):
        return {k: _strip_sql(x) for k, x in v.items() if not (k == "sql" or k.endswith("_sql"))}
    return v


def strip_for_json(tg: dict) -> dict:
    out = {}
    for k, v in tg.items():
        if k.endswith("_sql"):
            continue
        if isinstance(v, dict) and "rows" in v and "sql" in v:
            out[k] = {"total": v["total"], "top": v["rows"]}
            if v.get("not_evaluable_columns"):
                out[k]["not_evaluable_columns"] = v["not_evaluable_columns"]
        elif k == "enrichment" and v:
            out[k] = strip_for_json(v)
        elif k == "trends":
            out[k] = _strip_sql(v)
        else:
            out[k] = v
    return out


def write_outputs(case, con, tg: dict, res: Path) -> list[Path]:
    outs = [write_query(case, con, res / "recipient_domains_classified.csv", tg["domains_sql"])]
    for name in ("organizations", "countries", "mailbox_providers", "locales"):
        outs.append(write_query(case, con, res / f"{name}.csv", tg[name]["sql"],
                                tg[name].get("not_evaluable_columns")))
    if tg["mail_hosts"]:
        outs.append(write_query(case, con, res / "mail_hosts.csv", tg["mail_hosts"]["sql"]))
    outs.append(write_query(case, con, res / "campaigns.csv", tg["campaigns"]["sql"],
                            tg["campaigns"].get("not_evaluable_columns")))
    outs.append(write_query(case, con, res / "campaign_link_domains.csv", tg["campaign_link_domains_sql"]))
    outs.append(write_query(case, con, res / "campaign_hourly.csv", tg["campaign_hourly_sql"]))
    outs.append(write_csv(case, res / "domain_types.csv", tg["domain_types"]))
    outs.append(write_csv(case, res / "languages.csv", tg["languages"],
                          (tg.get("not_evaluable_columns") or {}).get("languages")))
    outs.append(write_csv(case, res / "scripts.csv", tg["scripts"]))
    tr = tg["trends"]
    if tr.get("earliest_sends") is not None:
        outs.append(write_query(case, con, res / "earliest_sends.csv", tr["earliest_sends_sql"]))
    if tr.get("repeat_recipients") is not None:
        outs.append(write_query(case, con, res / "repeat_recipients_by_rank.csv", tr["repeat_recipients"]["sql"]))
    en = tg.get("enrichment")
    if en:
        outs.append(write_query(case, con, res / "enriched_domains.csv", en["domains"]["sql"]))
        outs.append(write_query(case, con, res / "enriched_campaigns.csv", en["campaigns"]["sql"]))
        outs.append(write_csv(case, res / "sectors.csv", en["sectors"]))
        outs.append(write_csv(case, res / "intents.csv", en["intents"]))
    return outs


def _mail_host(r: dict) -> str:
    if r.get("mail_host"):
        return clean(r["mail_host"], 60)
    return "not in this export (no mx column)" if r.get("mx_state") == "not in this export" else "not recorded"


def _outcomes(q: dict) -> str:
    text = (f"Outcomes per recipient: {num(q['recipients_delivered'])} delivered at least once, "
            f"{num(q['recipients_bounced_or_blocked'])} had at least one bounce or block, "
            f"{num(q['recipients_dropped'])} had a drop, {num(q['recipients_engaged'])} opened or clicked, "
            f"{num(q['recipients_reported_spam'])} reported spam.")
    if q["recipients_delivered"]:
        text += (f" Never delivered (a bounce, block or drop and no delivery): {num(q['recipients_never_delivered'])}"
                 f" of {num(q['recipients_with_outcome'])} recipients with a delivery outcome "
                 f"({_pct(q['recipients_never_delivered'], q['recipients_with_outcome'])}). A high never-delivered "
                 f"share suggests a scraped or bought list; a bounce or block followed by a delivery is more often "
                 f"rate limiting or a temporary failure.")
    elif q["recipients_with_outcome"]:
        text += (" The exports hold no 'delivered' events (for example an export filtered to bounces), so "
                 "addresses that could not be delivered cannot be told apart from ones that were.")
    if q.get("records_without_event"):
        text += (f" {num(q['records_without_event'])} record(s) from exports without an event column are not "
                 f"counted here.")
    return text


def _personalization(pz: dict) -> str:
    how = ""
    if pz["units_by_record"]:
        noun = "messages or records"
        how = (f"; {num(pz['units_by_record'])} of them are records from exports without message_id and event "
               f"columns, each counted on its own, so the figure can be higher than the number of messages")
    else:
        noun = "messages"
    if pz["units_by_processed_record"]:
        how += (f"; {num(pz['units_by_processed_record'])} of them counted from 'processed' records because they "
                f"have no message_id")
    text = (f"Personalization: {num(pz['personalized'])} of {num(pz['units'])} {noun} "
            f"({_pct(pz['personalized'], pz['units'])}{how}) had a subject naming the recipient's address, domain, "
            f"organization, mailbox or first name; {num(pz['sender_in_recipient_domain'])} used a From address in "
            f"the recipient's own organization domain (impersonating the recipient's organization)")
    if pz.get("sender_in_recipient_mailbox_domain"):
        text += (f"; {num(pz['sender_in_recipient_mailbox_domain'])} more used one at the recipient's consumer or "
                 f"ISP mailbox domain, which is not counted as impersonation")
    return text + f"; and {num(pz['sender_is_recipient'])} used the recipient's own address as From."


def render(tg: dict, top: int, section: int) -> list[str]:
    L: list[str] = []
    w = L.append
    ev = tg["evaluable"]
    w(f"## {section}. Targeting: who was sent to\n")
    w("Built offline from the recipient domains, subjects and senders in the exports. Domain types, countries and "
      f"mail hosting come from dated, hand-compiled tables (compiled {tg['knowledge_compiled']}) and from the MX "
      "host SendGrid recorded for deliveries; nothing was looked up online. They are heuristics, and every table says "
      "what its values rest on. Recipient addresses are not listed here, and a From address that is also a "
      f"recipient address in this case is shown as `{RCPT_MASK}@domain`: `valkyrie-ir sendgrid recipients CASE "
      "--include-personal-data` writes both to a restricted folder."
      + _partial(tg, "event", "email", "subject", "from_addr") + "\n")
    if not ev["recipients"]:
        w("Not evaluable: the exports have no recipient (email) column.\n")
        return L
    c = tg["trends"]["concentration"]
    q = tg["trends"].get("list_quality")
    pz = tg["trends"]["personalization"]
    camps = tg["campaigns"]
    bullets = [
        f"Recipients: {num(c['recipients'])} distinct addresses in "
        f"{num(sum(r['domains'] for r in tg['domain_types']))} domains; {_pct(c['mailbox_recipients'], c['recipients'])} "
        f"at consumer or ISP mailbox domains and {_pct(c['organization_recipients'], c['recipients'])} at "
        f"organization, education, government or other domains. The 10 largest domains hold "
        f"{_pct(c['top10_domains_recipients'], c['recipients'])} of recipients.",
    ]
    if q:
        bullets.append(_outcomes(q))
    if pz["units"]:
        bullets.append(_personalization(pz))
    if tg.get("senders_also_recipients"):
        bullets.append(f"{num(tg['senders_also_recipients'])} From address(es) are also recipient addresses in this "
                       f"case. They are withheld where they equal the message's own recipient and shown as "
                       f"`{RCPT_MASK}@domain` otherwise (here, in §6 and in the enrichment export), and listed in "
                       f"full only in the restricted export (`senders_also_recipients.csv`).")
    if ev["campaigns"]:
        bullets.append(f"Campaigns (heuristic grouping, below): {num(camps['total'])}.")
    langs = [r for r in tg["languages"] if r["lang"] != "und"]
    if langs:
        bullets.append("Subject languages (heuristic): " + ", ".join(
            f"{r['language']} {_lb(r['processed'], r)} sends" for r in langs[:8]) + ".")
    L += [f"- {b}" for b in bullets]
    w("")

    w(f"### {section}.1 Recipient domain types\n")
    w("Type comes from the domain alone: a known consumer or ISP mailbox domain, or a registry suffix such as .edu, "
      ".ac.uk, .gov, .gob.es or .mil. Everything else is 'organization or other'." + _partial(tg, "event") + "\n")
    L += _table(["Type", "Domains", "Recipients", "Processed", "Delivered", "Bounced/blocked", "Dropped", "Opened",
                 "Clicked"],
                [[r["domain_type"], num(r["domains"]), num(r["recipients"]), _lb(r["processed"], r),
                  _lb(r["delivered"], r), _lb(r["bounced_or_blocked"], r), _lb(r["dropped"], r),
                  _lb(r["openers"], r), _lb(r["clickers"], r)]
                 for r in tg["domain_types"]] or [["none", "", "", "", "", "", "", "", ""]])
    w("")

    org = tg["organizations"]
    w(f"### {section}.2 Organizations targeted\n")
    w(f"Organization domains (subdomains folded into the registrable domain, using hand-compiled public-suffix "
      f"rules), excluding consumer and ISP mailbox domains, by recipients. Showing {min(top, len(org['rows'])):,} of "
      f"{org['total']:,}; all are in `organizations.csv`. 'Opened' and 'Clicked' count recipients. Mail host is the "
      f"provider of the MX host SendGrid delivered to (for an organization, Google means Google Workspace and "
      f"Microsoft 365 means Exchange Online). 'Domains' counts the recipient domains folded into the organization "
      f"domain, the organization domain itself included.{_partial(tg, 'event', 'mx')}\n")
    if org["rows"]:
        L += _table(["Domain", "Type", "Domains", "Recipients", "Processed", "Delivered", "Bounced/blocked",
                     "Opened", "Clicked", "Country (basis)", "Mail host"],
                    [[defang(r["org_domain"]), r["domain_type"], num(r["domains"]), num(r["recipients"]),
                      _lb(r["processed"], r), _lb(r["delivered"], r), _lb(r["bounced_or_blocked"], r),
                      _lb(r["openers"], r), _lb(r["clickers"], r),
                      f"{clean(r['country'] or 'unknown', 60)} ({r['country_basis']})", _mail_host(r)]
                     for r in org["rows"][:top]])
        w("")

    mp = tg["mailbox_providers"]
    if mp["rows"]:
        w(f"### {section}.3 Consumer and ISP mailbox providers\n")
        w(f"Showing {min(top, len(mp['rows'])):,} of {mp['total']:,}.{_partial(tg, 'event')}\n")
        L += _table(["Provider", "Kind", "Domains", "Recipients", "Processed", "Delivered"],
                    [[clean(r["provider"], 60), r["kind"], num(r["domains"]), num(r["recipients"]),
                      _lb(r["processed"], r), _lb(r["delivered"], r)] for r in mp["rows"][:top]])
        w("")

    co = tg["countries"]
    w(f"### {section}.4 Countries (inferred from recipient domains)\n")
    w("Basis: a country-code TLD (.de, .co.uk, .рф), the home country of a national mailbox provider (web.de, "
      "mail.ru), or a US-restricted TLD (.gov, .mil). Generic TLDs (.com, .org), international providers "
      "(gmail.com), ccTLDs widely sold for generic use (.io, .co, .me) and TLDs not in the table give no country. A "
      "domain's country is where its registry or provider is, not where the recipient lives.\n")
    w(f"Showing {min(top, len(co['rows'])):,} of {co['total']:,} rows.{_partial(tg, 'event')}\n")
    L += _table(["Country", "Basis", "Domains", "Recipients", "Processed", "Delivered", "Clicked"],
                [[clean(r["country"], 60), r["basis"], num(r["domains"]), num(r["recipients"]),
                  _lb(r["processed"], r), _lb(r["delivered"], r), _lb(r["clickers"], r)] for r in co["rows"][:top]]
                or [["none", "", "", "", "", "", ""]])
    w("")

    if tg["mail_hosts"]:
        mh = tg["mail_hosts"]
        w(f"### {section}.5 Mail hosting (from recorded MX hosts)\n")
        w(f"Provider of the most common MX host recorded per recipient domain. Showing {min(top, len(mh['rows'])):,} "
          f"of {mh['total']:,}. Domains whose records all come from exports without an mx column are counted as "
          f"'not in this export', not as having no MX host.{_partial(tg, 'mx', 'event')}\n")
        L += _table(["Mail host", "Domains", "Recipients", "Delivered"],
                    [[clean(r["mail_host"], 60), num(r["domains"]), num(r["recipients"]), _lb(r["delivered"], r)]
                     for r in mh["rows"][:top]])
        w("")

    w(f"### {section}.6 Campaigns\n")
    if not ev["campaigns"]:
        w("Not evaluable: the exports have neither a subject nor a From column.\n")
    else:
        w("A campaign here is the set of messages with the same From address and the same subject after "
          "normalization, a heuristic grouping, not a SendGrid object. From: recipient names in the local part and "
          "the domain are masked (see the start of the report); digit runs become `#` (`notify#`), and a word that "
          "looks like an ID "
          "(8 or more hex characters, 20 or more characters, or two or more digit runs) becomes `#` as a whole; "
          "subdomains fold into the registrable domain; a From domain that is each recipient's own organization domain "
          "becomes `<rcpt-org-domain>`; a From address equal to the recipient's own address is withheld, and one that "
          f"is also a recipient address in this case is shown as `{RCPT_MASK}@domain` (`{RCPT_MASK}@<several domains>` "
          "when such addresses at several domains send one subject, "
          f"`{RCPT_MASK}@<rcpt-org-domain>` when each is in its recipient's own organization, at several "
          "organizations, and none is outside it). A subject sent from three or more From addresses "
          "that each sent it at most twice, or from three or more addresses none of which sent more than a third of "
          "its messages (at one domain: none of which sent most of them), is one campaign from "
          "`<various From addresses>@domain` (`@<several domains>` across domains); a From address that is a "
          "recipient address joins it only when it sent the subject at most twice. Subject: the masked subject "
          "(recipient mailbox names and names, `<email>`), normalized (NFKC, invisible characters removed, lower "
          "case). The recipient's domain and organization name (the label of its registrable domain, also read with "
          "'-' as a space or as nothing, and the part before the first '-') become `<rcpt-domain>` and `<rcpt-org>` "
          "when the word differs between the messages (a word that is the same in all of them, such as a brand, is "
          "kept). A name before a Japanese, Chinese or Korean honorific (様, さん, 先生, 님 ...) becomes `<rcpt-name>`. "
          "A subject whose name cannot be read from the mailbox name joins the same sender's campaign whose template "
          "it matches word for word. Numbers in any script become `#`, and so does a word that varies between "
          "otherwise identical subjects (random codes such as `Document XKQJZT is ready`): in all of them when five "
          "or more words fill that place and none holds more than 5% of their messages, otherwise in those sent at "
          "most twice when five or more of them fill it. The example subject is the campaign's most common masked subject, with the "
          "same domain and organization replacements. IDs (C0001 ...) are numbered by first send and change when "
          "evidence is added; the key next to them is a hash of the campaign's grouping sender (`sender_key` in "
          "`campaigns.csv`: masked as described) and template, so it reveals nothing that `campaigns.csv` does not "
          "show, and it stays the same unless added evidence changes them (for example a word that now differs "
          "between messages becomes a placeholder). Personalized counts a message whose subject names its own "
          "recipient's address, domain, organization or name (a recipient name counts only when every recipient of "
          "that subject has their own name in it). Language is a heuristic guess from the example subject "
          "(confidence in brackets). "
          f"Showing {min(top, len(camps['rows'])):,} of {camps['total']:,} by sends; all are in `campaigns.csv`, "
          f"with per-hour volumes in `campaign_hourly.csv` and clicked link domains in "
          f"`campaign_link_domains.csv`."
          f"{_partial(tg, 'event', 'message_id', 'originating_ip', 'url', 'template_id')}\n")

        def sender(r):
            note = f" ({_esc(r['sender_note'])})" if r.get("sender_note") else ""
            return code(r["sender"], 60) + note

        def rate(r):
            v = r["processed_per_minute"]
            return "" if v is None else ("≥ " if r.get("records_without_event") else "") + f"{v:,}"
        L += _table(["ID", "Key", "From", "Subject template", "Language", "Processed", "Recipients", "Domains",
                     "Delivered", "Bounced/blocked", "Opened", "Clicked", "Personalized", "First send (UTC)",
                     "Last send (UTC)", "Sends/min"],
                    [[r["campaign_id"], f"`{r['campaign_key']}`", sender(r), code(r["template"], 90),
                      f"{clean(r['language'] or r['lang'], 30)} ({r['lang_confidence']})", _lb(r["processed"], r),
                      num(r["recipients"]), num(r["recipient_domains"]), _lb(r["delivered"], r),
                      _lb(r["bounced_or_blocked"], r), _lb(r["openers"], r), _lb(r["clickers"], r),
                      _pct(r["personalized_units"], r["units"]), r["first_processed_utc"] or "",
                      r["last_processed_utc"] or "", rate(r)] for r in camps["rows"][:top]]
                    or [["none"] + [""] * 15])
        w("")

    w(f"### {section}.7 Languages, scripts and locales\n")
    w("Script is exact (from Unicode character names). Language is a heuristic from script-specific letters, common "
      "words and diacritics; short subjects are often 'undetermined', and a guess resting on letters alone has low "
      "confidence. Model-assisted translation is described in the SendGrid triage guide."
      + _partial(tg, "event") + "\n")
    L += _table(["Language", "Code", "Campaigns", "Processed", "Recipients", "Confidence"],
                [[clean(r["language"] or r["lang"], 40), r["lang"], num(r["campaigns"]), _lb(r["processed"], r),
                  _n(r["recipients"]), r["confidence"]] for r in tg["languages"]] or [["none", "", "", "", "", ""]])
    w("")
    L += _table(["Script", "Campaigns", "Processed"],
                [[clean(r["script"], 60), num(r["campaigns"]), _lb(r["processed"], r)] for r in tg["scripts"]]
                or [["none", "", ""]])
    w("")
    lo = tg["locales"]
    w(f"Language by recipient country (locale targeting). Showing {min(top, len(lo['rows'])):,} of {lo['total']:,}; "
      f"all are in `locales.csv`.\n")
    L += _table(["Language", "Country", "Recipients", "Processed"],
                [[clean(r["language"] or r["lang"], 40), clean(r["country"], 60), _n(r["recipients"]),
                  _lb(r["processed"], r)] for r in lo["rows"][:top]] or [["none", "", "", ""]])
    w("")

    tr = tg["trends"]
    w(f"### {section}.8 Trends\n")
    rr = tr.get("repeat_recipients")
    es = tr.get("earliest_sends")
    if rr:
        how = ""
        if rr.get("counted_per_record"):
            how = (f" Messages are counted per message ID, or per 'processed' record without one; "
                   f"{num(rr['counted_per_record'])} record(s) from exports with neither a message_id nor an event "
                   f"column are each counted as a message, so these figures can be too high.")
        w(f"- Repeat messages: {num(rr['recipients_sent_more_than_once'])} recipients were sent more than one message; "
          f"the most to one recipient was {num(rr['max_sends_to_one_recipient'])}. Addresses sent to many times can be "
          f"the sender's own monitoring or test inboxes; their domains are below and the addresses are in the "
          f"restricted export.{how}")
    if es is None:
        w("- The earliest sends cannot be listed: no export has an event column, so 'processed' (send) records cannot "
          "be told apart from other events.")
    elif es:
        part = ""
        if "event" in (tg.get("partial") or {}):
            part = (f" Evidence {', '.join(map(str, tg['partial']['event']))} has no event column, so its records are "
                    f"not among them; an earlier send may be missing.")
        w(f"- The earliest sends often go to the sender's own test addresses. The first {len(es):,} 'processed' "
          f"events (`earliest_sends.csv` holds the first {tr['earliest_sends_csv_cap']:,}, or all of them if there "
          f"are fewer):{part}\n")
        L += _table(["Time (UTC)", "Recipient domain", "Type", "Campaign", "Originating IP", "Record"],
                    [[r["ts_utc"], defang(r["domain"]), r["domain_type"] or "", r["campaign_id"],
                      # a record without the value reads as §4 names it, not as an empty value
                      "n/a (not in this record)" if r["originating_ip"] is None else code(r["originating_ip"], 45),
                      f"`{r['record_id'][:16]}…`"] for r in es])
        w("")
    else:
        w("- The exports hold no 'processed' (send) event with a usable timestamp, so the earliest sends cannot be "
          "listed.")
    if rr and rr["top"]:
        w(f"\nRecipients sent the most messages (domain only; rank 1 = most). Showing {len(rr['top']):,} of "
          f"{num(rr['recipients_sent_more_than_once'])}; all are in `repeat_recipients_by_rank.csv`.\n")
        L += _table(["Rank", "Domain", "Type", "Messages", "Campaigns", "First send (UTC)"],
                    [[num(r["rank"]), defang(r["domain"]), r["domain_type"] or "", num(r["messages"]),
                      num(r["campaigns"]), r["first_send_utc"] or "n/a"] for r in rr["top"]])
        w("")
    elif not rr:
        w("- Repeat messages cannot be counted: the exports have no recipient column.")
    w("")
    return L


def render_enrichment(en: dict | None, top: int, section: int) -> list[str]:
    L: list[str] = []
    w = L.append
    w(f"## {section}. Model-assisted enrichment (model-generated, unverified)\n")
    if not en:
        w("No enrichment has been imported. `valkyrie-ir sendgrid enrich-export CASE` writes the questions "
          "(organization domains and campaign subjects, masked as in this report). `valkyrie-ir sendgrid enrich-run` "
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
    w(f"- Coverage: {num(cv['org_domains_enriched'])} of {num(cv['org_domains'])} organization domains "
      f"({_pct(cv['org_recipients_enriched'], cv['org_recipients'])} of their recipients); "
      f"{num(cv['campaigns_enriched'])} of {num(cv['campaigns'])} campaigns "
      f"({_pct(cv['processed_enriched'], cv['processed'])} of sends).")
    un = [(cv.get(f"{k}_answers_unmatched") or 0, k[:-1], cv.get(f"{k}_answers_unmatched_imports") or [])
          for k in ("subjects", "domains")]
    for n, kind, imports in un:
        if n:
            w(f"- **{num(n)} imported {kind} answer(s) match no {'campaign' if kind == 'subject' else 'organization domain'}"
              f" of this analysis** (import {', '.join(map(str, imports))}): the evidence or the grouping changed after "
              f"their export, so their keys no longer exist. They are not shown. Run `valkyrie-ir sendgrid "
              f"enrich-export` again and import answers for the new questions.")
    w("")
    w(f"### {section}.1 Sectors\n")
    L += _table(["Sector", "Organization domains", "Recipients", "Processed", "Clicked"],
                [[clean(r["sector"], 80), num(r["org_domains"]), num(r["recipients"]), _lb(r["processed"], r),
                  _lb(r["clickers"], r)] for r in en["sectors"]] or [["none", "", "", "", ""]])
    w("")
    d = en["domains"]
    w(f"### {section}.2 Organizations\n")
    w(f"Showing {min(top, len(d['rows'])):,} of {d['total']:,} enriched organization domains by recipients; all are "
      f"in `enriched_domains.csv`.\n")
    # Free-text answers (organization, country, description) are shown as code: a model steered by attacker-written
    # subjects could put table or link syntax in them. Sector and confidence come from fixed vocabularies.
    L += _table(["Domain", "Recipients", "Organization", "Sector", "HQ country", "Confidence", "Description"],
                [[defang(r["org_domain"]), num(r["recipients"]), code(r["organization"], 80),
                  clean(r["sector"], 60), code(r["hq_country"], 60), r["confidence"] or "",
                  code(r["description"], 200)] for r in d["rows"][:top]] or [["none", "", "", "", "", "", ""]])
    w("")
    w(f"### {section}.3 Intent\n")
    L += _table(["Intent", "Campaigns", "Processed"],
                [[clean(r["intent"], 60), num(r["campaigns"]), _lb(r["processed"], r)] for r in en["intents"]]
                or [["none", "", ""]])
    w("")
    c = en["campaigns"]
    w(f"### {section}.4 Campaign subjects, translated\n")
    w(f"Showing {min(top, len(c['rows'])):,} of {c['total']:,} enriched campaigns by sends; all are in "
      f"`enriched_campaigns.csv`.\n")
    L += _table(["Campaign", "Processed", "Language", "Subject (example)", "English", "Intent", "Impersonates",
                 "Theme", "Confidence"],
                [[r["campaign_id"], _lb(r["processed"], r), code(r["language"], 40), code(r["example_subject"], 100),
                  code(r["translation_en"], 140), clean(r["intent"], 40), code(r["impersonated_brand"], 60),
                  code(r["theme"], 60), r["confidence"] or ""] for r in c["rows"][:top]]
                or [["none", "", "", "", "", "", "", "", ""]])
    w("")
    return L
