"""The shareable SendGrid report (``valkyrie-ir sendgrid report CASE --shareable``).

A second report, written from the same analysis as the full one, for readers outside the response team: Markdown,
JSON and a results folder of CSV tables, hashed into the audit log with the full report and checked by the privacy
gate like it. It holds aggregate figures and indicators only:

- coverage: per export its evidence number, source, role, SHA-256, record counts, requested window, export cap,
  missing part and span; duplicates across exports, the time the exports cover, gaps and the time between windows;
- totals, the events per SendGrid event type (other values of the event column in one row, never shown), the
  timeline (hourly or daily, and per minute, with coverage) and the busiest minute;
- originating IPs, with their counts and API key counts (values that are not IP addresses in one row, never shown);
- sender registrable domains (never local parts) and link domains (hosts only, never paths or queries);
- recipient domain types, organisation domains, consumer and ISP mailbox providers, countries and mail hosts;
- campaigns by ID and key, with their sender domain, language, script, volumes and outcomes;
- languages, scripts and language by recipient country;
- enrichment labels from fixed vocabularies (sector and intent) and a model's language name when it is one the tool
  knows;
- the comparison with SendGrid's daily statistics (global scope only), and what the evidence cannot show.

It never holds subjects, subject templates or example subjects, From local parts or full From addresses, display
names, bounce or deferral reasons, URLs beyond the host, recipient addresses or mailbox names in any form, API key
IDs, message IDs, record IDs, evidence file names, export filters or other text given at intake (custody, supplier,
notes), column names from the exports, subuser names, or free-text enrichment answers (organisation names,
descriptions, countries, translations, brands, themes, notes).

Small groups that could identify a person: an organisation domain (a recipient domain that is not a consumer or ISP
mailbox domain, with its subdomains) with fewer than SMALL_GROUP recipients (mailboxes: addresses without their
'+tag') is folded into one row, FOLDED, and a sender domain that is such an organisation domain is shown as
SMALL_SENDER. Domains are compared in one spelling (canonical_org), so a Unicode, xn-- or full-stop variant of a
small organisation's domain is folded too.

The report needs the recipients: it is refused when an activity export has no email column, unless the analyst
accepts that (--accept-no-email-column); the report then says which exports' recipients are unknown.
"""

import json
import os
from pathlib import Path

from valkyrie_ir import __version__, knowledge
from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.knowledge import lang
from valkyrie_ir.sendgrid.analyze import _fix_times, _json_table, _rows, ip_class
from valkyrie_ir.sendgrid.report import (DAILY_SHOWN, HOURLY_SHOWN, _table, clean, code, defang, num, write_csv,
                                         write_query)

SMALL_GROUP = 5
FOLDED = f"other (fewer than {SMALL_GROUP} recipients each)"
SMALL_SENDER = f"<a recipient organisation domain with fewer than {SMALL_GROUP} recipients>"
OWN_ORG = "<rcpt-org-domain>"
SEVERAL = "<several domains>"
NO_SENDER_DOMAIN = "(no sender domain)"
PREFIX = "sendgrid-shareable"
# Event names SendGrid writes (lower-cased at intake), and the tool's own label for exports without an event column.
# Any other value in the event column is counted in one row, never shown.
KNOWN_EVENTS = ("processed", "dropped", "delivered", "deferred", "bounce", "blocked", "open", "click", "spamreport",
                "unsubscribe", "group_unsubscribe", "group_resubscribe", "", "(no event column)")
NOT_IP = "(not an IP address)"

HOLDS = [
    "coverage of the exports: evidence numbers, source types, SHA-256 hashes, record counts, requested windows, the "
    "export cap, missing parts, duplicates across exports and gaps",
    "totals, events per SendGrid event type (other values in the event column are counted in one row, never "
    "shown), the timeline per hour or day and per minute with its coverage, and the busiest minute",
    "originating IPs with their counts (values that are not IP addresses are counted in one row, never shown)",
    "sender registrable domains (never local parts) and link domains (hosts only, never paths or queries)",
    "recipient domain types, organisation domains, consumer and ISP mailbox providers, countries and mail hosts",
    "campaigns by ID and key with their sender domain, language, script, volumes and outcomes",
    "languages, scripts and language by recipient country",
    "enrichment labels from fixed vocabularies (sector, intent) and a model's language name when it is one the tool "
    "knows",
    "the comparison with SendGrid's daily statistics (global scope) and what the evidence cannot show",
]
LEAVES_OUT = [
    "subjects, subject templates and example subjects",
    "From local parts, full From addresses and display names",
    "bounce, drop and deferral reasons",
    "URLs beyond the host (paths and queries)",
    "recipient addresses and recipient mailbox names in any form",
    "API key IDs, message IDs and record IDs",
    "evidence file names, export filters and other text given at intake (custody, supplier, notes), and column "
    "names from the exports",
    "subuser names",
    "free-text enrichment answers (organisation names, descriptions, countries, translations, brands, themes, "
    "notes)",
    f"organisation domains with fewer than {SMALL_GROUP} recipients, which are folded into one row",
]


def _q(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _evc(ev: bool, cond: str = "event = 'processed'") -> str:
    if not ev:
        return "CAST(NULL AS BIGINT)"
    return f"CASE WHEN count(*) FILTER (WHERE event IS NULL) = count(*) THEN NULL ELSE count(*) FILTER (WHERE {cond}) END"


def canonical_org(domain: str) -> str:
    """The organisation (registrable) domain of a domain in one spelling: NFKC and case folded, invisible characters
    removed, an ideographic or full-width full stop read as '.', a trailing dot dropped, and in its IDNA ASCII (xn--)
    form, so that 'bücher.example', 'XN--BCHER-KVA.example.' and 'tinyfive。example' compare equal to their plain
    forms."""
    from valkyrie_ir.sendgrid import privacy
    if not domain:
        return ""
    d = privacy.normalise(domain).replace("\u3002", ".").replace("\uff0e", ".").replace("\uff61", ".")
    d = privacy.idna_ascii(d).rstrip(".")
    return knowledge.registrable_domain(d)[0] if d else ""


def _prepare(con) -> None:
    """vk_sh_org (recipients per organisation domain in its canonical spelling, each mailbox counted once whatever
    its '+tag'), vk_sh_small (every spelling of the organisation and recipient domains folded), vk_sh_sender (the
    sender domain shown per From value) and the vocabularies enrichment labels are checked against."""
    doms = [r[0] for r in con.execute("""
        SELECT DISTINCT d FROM (SELECT org_domain AS d FROM vk_dom UNION ALL SELECT dn FROM vk_dom
                                UNION ALL SELECT s_dom FROM vk_sender UNION ALL SELECT s_org FROM vk_sender
                                UNION ALL SELECT rdom FROM vk_rcpt_norm)
        WHERE coalesce(d, '') <> '' ORDER BY 1""").fetchall()]
    _json_table(con, "vk_sh_dmap", {"dom": doms, "corg": [canonical_org(d) for d in doms]})
    # Recipients per canonical organisation: distinct mailboxes (privacy.bkey: the address without its '+tag').
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_sh_org AS
                   SELECT m.corg, count(DISTINCT r.bkey) FILTER (WHERE contains(r.bkey, '@')) AS recipients,
                          bool_or(r.consumer) AS is_mailbox
                   FROM vk_rcpt_norm r JOIN vk_sh_dmap m ON m.dom = r.rdom
                   WHERE m.corg <> '' GROUP BY 1""")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_sh_small AS
                    SELECT DISTINCT d.dom AS org_domain, d.corg FROM vk_sh_dmap d JOIN vk_sh_org o USING (corg)
                    WHERE o.recipients < {SMALL_GROUP} AND NOT o.is_mailbox""")
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_sh_sender AS
        SELECT s.from_addr, s.addr, s.s_org, coalesce(dm.corg, s.s_org) AS s_corg,
               CASE WHEN coalesce(s.s_org, '') = '' THEN {_q(NO_SENDER_DOMAIN)}
                    WHEN m.corg IS NOT NULL THEN {_q(SMALL_SENDER)}
                    ELSE s.s_org_shown END AS sender_domain
        FROM vk_sender s LEFT JOIN vk_sh_dmap dm ON dm.dom = s.s_dom
             LEFT JOIN (SELECT DISTINCT corg FROM vk_sh_small) m ON m.corg = dm.corg""")
    names = sorted(lang.LANG_NAMES.items())
    _json_table(con, "vk_sh_lang", {"name": [v.lower() for _, v in names] + [k for k, _ in names],
                                    "language": [v for _, v in names] * 2})
    _json_table(con, "vk_sh_vocab", {"kind": ["sector"] * len(knowledge.SECTORS) + ["intent"] * len(knowledge.INTENTS),
                                     "value": list(knowledge.SECTORS) + list(knowledge.INTENTS)})


def _sql(a: dict, en: bool) -> dict[str, str]:
    """The SQL of every table built here (the others come from the analysis)."""
    s, tg = a["summary"], a["targeting"]
    ev = s["field_availability"]["event"]["state"] != "none"
    em = s["field_availability"]["email"]["state"] != "none"
    p = _evc(ev)
    rwe = "count(*) FILTER (WHERE event IS NULL) AS records_without_event"
    out = {}
    out["sender_domains"] = f"""
        SELECT s.sender_domain, count(DISTINCT s.addr) FILTER (WHERE s.addr <> '') AS from_addresses,
               {p} AS processed, count(*) AS records, {rwe},
               {"count(DISTINCT e.email) FILTER (WHERE e.email <> '')" if em else "CAST(NULL AS BIGINT)"} AS recipients,
               count(DISTINCT e.cid) AS campaigns,
               strftime(min(e.ts_utc), '%Y-%m-%dT%H:%M:%SZ') AS first_utc,
               strftime(max(e.ts_utc), '%Y-%m-%dT%H:%M:%SZ') AS last_utc
        FROM vk_cev e JOIN vk_sh_sender s USING (from_addr)
        GROUP BY 1 ORDER BY processed DESC NULLS LAST, records DESC, sender_domain"""
    sector = ("CASE WHEN v.value IS NOT NULL THEN v.value END" if en else "CAST(NULL AS VARCHAR)")
    join = ("LEFT JOIN vk_en_domain x ON x.key = o.org_domain "
            "LEFT JOIN vk_sh_vocab v ON v.kind = 'sector' AND v.value = x.sector" if en else "")
    out["organisations"] = f"""
        WITH o AS ({tg['organisations']['sql']}),
        f AS (SELECT CASE WHEN sm.org_domain IS NOT NULL THEN {_q(FOLDED)} ELSE o.org_domain END AS shown,
                     o.*, {sector} AS sector
              FROM o LEFT JOIN vk_sh_small sm ON sm.org_domain = o.org_domain {join})
        SELECT shown AS org_domain, count(*) AS organisations,
               CASE WHEN shown = {_q(FOLDED)} THEN NULL ELSE min(domain_type) END AS domain_type,
               sum(domains) AS domains, sum(recipients) AS recipients, sum(processed) AS processed,
               sum(delivered) AS delivered, sum(bounced_or_blocked) AS bounced_or_blocked, sum(dropped) AS dropped,
               sum(openers) AS openers, sum(clickers) AS clickers, sum(records_without_event) AS records_without_event,
               CASE WHEN shown = {_q(FOLDED)} THEN NULL ELSE min(country) END AS country,
               CASE WHEN shown = {_q(FOLDED)} THEN NULL ELSE min(country_basis) END AS country_basis,
               CASE WHEN shown = {_q(FOLDED)} THEN NULL ELSE min(mail_host) END AS mail_host,
               CASE WHEN shown = {_q(FOLDED)} THEN NULL ELSE min(sector) END AS sector,
               strftime(min(first_processed_utc), '%Y-%m-%dT%H:%M:%SZ') AS first_processed_utc
        FROM f GROUP BY shown
        ORDER BY shown = {_q(FOLDED)}, recipients DESC, org_domain"""
    en_cols = (", CASE WHEN vi.value IS NOT NULL THEN vi.value END AS enriched_intent, "
               "sl.language AS enriched_language" if en else "")
    en_join = ("LEFT JOIN vk_en_subject x ON x.key = c.template_key "
               "LEFT JOIN vk_sh_vocab vi ON vi.kind = 'intent' AND vi.value = x.intent "
               "LEFT JOIN vk_sh_lang sl ON sl.name = lower(trim(x.language))" if en else "")
    out["campaigns"] = f"""
        WITH sd AS (SELECT e.cid, count(DISTINCT s.s_corg) FILTER (WHERE s.s_org <> '') AS n,
                           min(s.sender_domain) FILTER (WHERE s.s_org <> '') AS one
                    FROM vk_cev e JOIN vk_sh_sender s USING (from_addr) GROUP BY 1)
        SELECT c.campaign_id, c.campaign_key,
               CASE WHEN ends_with(c.sender, {_q('@' + OWN_ORG)}) THEN {_q(OWN_ORG)}
                    WHEN sd.n = 1 THEN sd.one WHEN sd.n > 1 THEN {_q(SEVERAL)}
                    ELSE {_q(NO_SENDER_DOMAIN)} END AS sender_domain,
               l.lang, n.language, l.lang_confidence, l.script, c.processed, c.records, c.records_without_event,
               c.recipients, c.recipient_domains, c.request_keys, c.originating_ips,
               CASE WHEN coalesce(c.top_originating_ip, '') = '' OR c.top_originating_ip IN (SELECT ip FROM vk_sh_ip)
                    THEN c.top_originating_ip ELSE {_q(NOT_IP)} END AS top_originating_ip,
               c.delivered, c.bounced_or_blocked, c.dropped, c.deferred, c.recipients_failed, c.openers, c.clickers,
               c.clicks, c.spam_reports, c.unsubscribes, c.link_domains, c.template_ids, c.units,
               c.personalised_units, c.sender_in_rcpt_domain_units, c.processed_per_minute,
               strftime(c.first_processed_utc, '%Y-%m-%dT%H:%M:%SZ') AS first_processed_utc,
               strftime(c.last_processed_utc, '%Y-%m-%dT%H:%M:%SZ') AS last_processed_utc{en_cols}
        FROM vk_campaign c JOIN vk_clang l USING (cid) LEFT JOIN kn_lang n USING (lang) LEFT JOIN sd USING (cid)
             {en_join}
        ORDER BY c.processed DESC NULLS LAST, c.records DESC, c.cid"""
    return out


def _top(con, sql: str, top: int) -> dict:
    total = con.execute(f"SELECT count(*) FROM ({sql})").fetchone()[0]
    return {"total": total, "top": _rows(con, f"SELECT * FROM ({sql}) LIMIT {int(top)}")}


def exports_without_email(case: Case) -> list[int]:
    """Evidence numbers of the parsed activity exports without a recipient (email) column."""
    return [e["evidence_id"] for e in case.evidence
            if e.get("role") == "parsed" and e.get("source_type") == "sendgrid-activity-csv"
            and "email" not in (e.get("column_map") or {})]


def refusal_without_email(missing: list[int], every: bool) -> str:
    """Why --shareable is refused when exports have no email column (see the CLI's --accept-no-email-column)."""
    which = ("no activity export has a" if every else
             f"evidence {', '.join(map(str, missing))} {'has' if len(missing) == 1 else 'have'} no")
    return (f"--shareable refused: {which} recipient (email) column, so {'the' if every else 'their'} recipients "
            f"are unknown. The privacy check cannot look for their addresses and mailbox names, organisation domains "
            f"with fewer than {SMALL_GROUP} recipients cannot be folded, and sender and link domains may be recipients' "
            f"own organisations. If a column holds the recipient, intake the exports in a new case with --map "
            f"COLUMN=email. To write the shareable report anyway, with this stated in it, add "
            f"--accept-no-email-column. Nothing was written.")


def _unknown_recipients(sh: dict) -> str | None:
    missing, every = sh.get("recipients_unknown_in") or [], sh.get("recipients_unknown_in_every_export")
    if not missing:
        return None
    if every:
        return ("No activity export has a recipient (email) column, so the recipients are unknown: no file could be "
                "checked for recipient addresses or mailbox names, no organisation domain could be folded, and the "
                "sender and link domains may be recipients' own organisations (written with "
                "--accept-no-email-column).")
    return (f"Evidence {', '.join(map(str, missing))} {'has' if len(missing) == 1 else 'have'} no recipient (email) "
            f"column, so {'its' if len(missing) == 1 else 'their'} recipients are unknown: the files were checked only "
            f"for the recipient addresses and mailbox names of the other exports, organisation domains were folded "
            f"only by those recipients, and the sender and link domains may be the own organisations of the unknown "
            f"recipients (written with --accept-no-email-column).")


def _events(events: list[dict]) -> list[dict]:
    """Records per SendGrid event type; values that are not a SendGrid event name are added up in one row."""
    out = [dict(r) for r in events if r["event"] in KNOWN_EVENTS]
    other = [r for r in events if r["event"] not in KNOWN_EVENTS]
    if other:
        out.append({"event": f"other values ({len(other):,})", "records": sum(r["records"] for r in other)})
    return out


def _load_ips(con) -> int:
    """vk_sh_ip: the originating_ip values that read as IP addresses. Returns the number of other values."""
    vals = [r[0] for r in con.execute("SELECT DISTINCT originating_ip FROM sg_ev WHERE originating_ip <> ''")
            .fetchall()]
    ok = [v for v in vals if ip_class(v) != "not an IP address"]
    _json_table(con, "vk_sh_ip", {"ip": ok})
    return len(vals) - len(ok)


def _ip_sql(sql: str, not_ip: int) -> str:
    """The originating-IP table of the analysis with every value that is not an IP address counted in one row."""
    head = "SELECT originating_ip AS ip,"
    if sql.count(head) != 1:
        raise RuntimeError("the originating-IP query of the analysis changed; update shareable._ip_sql")
    label = _q(f"values that are not IP addresses ({not_ip:,})")
    inner = sql.replace(head, f"SELECT CASE WHEN originating_ip IN (SELECT ip FROM vk_sh_ip) THEN originating_ip "
                              f"ELSE {label} END AS ip,", 1)
    return (f"SELECT * FROM ({inner}) q ORDER BY q.ip = {label}, q.processed DESC NULLS LAST, q.records DESC, "
            f"q.ip")


def _ip_shown(v):
    if v is None or v == "":
        return v
    return v if ip_class(v) != "not an IP address" else NOT_IP


def _read_first(a: dict) -> list[str]:
    """Coverage statements built from the analysis' structured results (no evidence text, no file names)."""
    out = []
    act = [c for c in a["coverage"]]
    if not act:
        out.append("No activity export has been parsed in this case.")
    for e in a["evidence"]:
        if e.get("role") in ("member-not-parsed", "member-skipped"):
            ack = " (acknowledged by the analyst as not needed)" if e.get("acknowledged_not_parsed") else ""
            out.append(f"Evidence {e['evidence_id']} is a zip member that was not parsed{ack}.")
    for c in act:
        for f in c["findings"]:
            if not f.startswith("Repeated column names"):   # column names from the export are left out
                f = f.replace("listed in §3", "listed in the full report").replace("in §3", "in the full report")
                out.append(f"Evidence {c['evidence_id']}: {f}")
    cf = a["cross_file"]
    if cf["combined_check"]["state"] != "done" and act:
        out.append(f"The check for missing slices across the exports was not run ({cf['combined_check']['state']}).")
    gaps = cf["combined_empty_minute_ranges"]
    if gaps:
        span = cf["combined_span"]
        longest = max(gaps, key=lambda g: g["minutes"])
        out.append(f"Across all exports, {sum(g['minutes'] for g in gaps):,} minute(s) between {span['from_utc']} and "
                   f"{span['to_utc']} have no {span['basis']}, in {len(gaps):,} gap(s); the longest is "
                   f"{longest['from_utc']} to {longest['to_utc']} ({longest['minutes']:,} min).")
    for n in cf["not_evaluable_exports"]:
        out.append(f"Evidence {n['evidence_id']} has {n['reason']}, so whether sends are missing in the time it covers "
                   f"is not evaluable.")
    if cf["unrequested_ranges"]:
        out.append(f"{len(cf['unrequested_ranges']):,} stretch(es) of time fall between the requested windows and were "
                   f"never exported.")
    removed = sum(d["records"] for d in cf["exact_duplicates_removed"])
    if removed:
        out.append(f"{removed:,} record(s) appear in more than one export and are counted once.")
    if cf["same_event_in_several_files_after_dedup"]:
        out.append(f"{cf['same_event_in_several_files_after_dedup']:,} record(s) describe the same message, event, time "
                   f"and recipient in several exports but hold different values, so both copies are counted: record "
                   f"and event counts can be too high by up to that number.")
    ser = a["summary"]["series"]
    if ser.get("note"):
        out.append(ser["note"])
    if ser.get("hours_not_covered"):
        out.append(f"{ser['hours_not_covered']:,} of the timeline's {ser['hours']:,} hours lie in time no export covers; "
                   f"they show n/a, not 0.")
    if ser.get("hours_not_covered_with_records"):
        out.append(f"{ser['hours_not_covered_with_records']:,} of the timeline's {ser['hours']:,} hours lie in time no "
                   f"export covers but hold records (for example opens, clicks or deliveries that trail an export's "
                   f"window): their counts are lower bounds and a count of 0 shows n/a.")
    rec = a.get("reconciliation")
    for r in (rec or {}).get("rows", []):
        if r["scope"] != "global" or not r.get("stats_processed"):
            continue
        if r.get("activity_count_is") == "not covered":
            out.append(f"SendGrid statistics: {r['stats_processed']:,} messages processed on {r['day']}; no activity "
                       f"export covers this day, so none of them is in the evidence.")
        elif r.get("activity_processed_messages") is not None:
            lower = r.get("activity_count_is") == "lower bound"
            part = r.get("activity_minutes_covered", 1440) < 1440
            out.append(f"SendGrid statistics: {r['stats_processed']:,} messages processed on {r['day']}; the exports "
                       f"hold {'at least ' if lower else ''}{r['activity_processed_messages']:,} "
                       f"({r['activity_processed_messages'] / r['stats_processed'] * 100:.1f}%)"
                       + (f", and cover only {r['activity_minutes_covered']:,} of its 1,440 minutes" if part else "")
                       + ".")
    return out


def _cannot_see(a: dict) -> list[str]:
    out = []
    for x in a["cannot_see"]:
        if ": the content of " in x:
            continue
        out.append(x.replace("(recorded in §2 and §3)", "(recorded in the full report)"))
    for e in a["evidence"]:
        if e.get("role") in ("member-not-parsed", "member-skipped"):
            out.append(f"Evidence {e['evidence_id']}: the content of a zip member that was not parsed.")
    return out


def build(con, a: dict, top: int, missing_email: list[int] | None = None) -> dict:
    """The shareable content: every table as {total, top} and the SQL of the CSV tables (``_sql``).
    ``missing_email``: the activity exports without an email column (accepted with --accept-no-email-column)."""
    s, tg = a["summary"], a["targeting"]
    if tg:
        _prepare(con)
    en = bool(tg and tg.get("enrichment") and tg["enrichment"].get("imports"))
    sh: dict = {"kind": "sendgrid shareable report", "holds": HOLDS, "leaves_out": LEAVES_OUT,
                "small_group_threshold": SMALL_GROUP, "folded_row": FOLDED}
    by_id = {e["evidence_id"]: e for e in a["evidence"]}
    sh["exports"] = [{
        "evidence_id": c["evidence_id"], "source_type": by_id[c["evidence_id"]].get("source_type"),
        "sha256": by_id[c["evidence_id"]].get("sha256"),
        "requested_start_utc": c["edges"].get("requested_start_utc"),
        "requested_end_utc": c["edges"].get("requested_end_utc"), "records_parsed": c["records_parsed"],
        "records_rejected": c["records_rejected"], "cap": c["cap"], "missing_part": c["edges"].get("missing"),
        "span_basis": c["span_basis"], "first_utc": c["first_utc"], "last_utc": c["last_utc"],
        "sort_order": c["sort_order"]} for c in a["coverage"]]
    sh["other_evidence"] = [{"evidence_id": e["evidence_id"], "source_type": e.get("source_type"),
                             "role": e.get("role"), "sha256": e.get("sha256") or None,
                             "acknowledged_not_parsed": bool(e.get("acknowledged_not_parsed"))}
                            for e in a["evidence"] if e["evidence_id"] not in {c["evidence_id"] for c in a["coverage"]}]
    cf = a["cross_file"]
    sh["cross_export"] = {k: cf[k] for k in ("exact_duplicates_removed", "same_event_in_several_files_after_dedup",
                                             "combined_span", "combined_empty_minute_ranges", "unrequested_ranges",
                                             "covered_intervals")}
    sh["cross_export"]["dedup_basis"] = cf["dedup"]["basis"]
    if missing_email:
        sh["recipients_unknown_in"] = list(missing_email)
        sh["recipients_unknown_in_every_export"] = (
            a["summary"]["field_availability"]["email"]["state"] == "none")
    sh["read_first"] = ([_unknown_recipients(sh)] if missing_email else []) + _read_first(a)
    t = s["totals"]
    sh["totals"] = {k: t.get(k) for k in ("records", "records_without_time", "first_utc", "last_utc", "messages",
                                          "messages_processed", "processed_records", "request_keys",
                                          "request_key_basis", "recipients", "recipients_processed")}
    sh["events"] = _events(s["events"])
    for k, c in (("first_send", "first_processed"), ("last_send", "last_processed")):
        r = s["citations"].get(c) or {}
        sh[k] = {"ts_utc": r.get("ts_utc"), "originating_ip": _ip_shown(r.get("originating_ip"))}
    sh["busiest_minute"] = s["peak_processed_minute"]
    sh["recipients_per_request"] = s["recipients_per_request"]
    sh["series"] = {k: v for k, v in s["series"].items()}
    sh["hourly"] = s["hourly"] if len(s["hourly"]) <= HOURLY_SHOWN else None
    sh["daily"] = s["daily"][:DAILY_SHOWN]
    inv = s["inventories"]
    not_ip = _load_ips(con)
    sh["_sql"] = {"originating_ips": _ip_sql(inv["originating_ips"]["sql"], not_ip)}
    ips = _top(con, sh["_sql"]["originating_ips"], top)
    for r in _fix_times(ips["top"], "first_utc", "last_utc"):
        r["ip_class"] = ip_class(r["ip"])
    sh["originating_ips"] = {"total": ips["total"], "top": ips["top"], "values_not_ip_addresses": not_ip,
                             "not_evaluable_columns": inv["originating_ips"].get("not_evaluable_columns", {}),
                             "empty_columns": inv["originating_ips"].get("empty_columns", {})}
    sh["link_domains"] = {"total": inv["link_domains"]["total"], "top": inv["link_domains"]["rows"],
                          "not_evaluable_columns": inv["link_domains"].get("not_evaluable_columns", {})}
    if tg:
        sh["_sql"].update(_sql(a, en))
        sh["sender_domains"] = _top(con, sh["_sql"]["sender_domains"], top)
        sh["organisations"] = _top(con, sh["_sql"]["organisations"], top)
        sh["campaigns"] = _top(con, sh["_sql"]["campaigns"], top)
        sh["campaigns"]["not_evaluable_columns"] = tg["campaigns"].get("not_evaluable_columns", {})
        sh["domain_types"] = tg["domain_types"]
        for k in ("mailbox_providers", "countries", "locales"):
            sh[k] = {"total": tg[k]["total"], "top": tg[k]["rows"]}
        sh["mail_hosts"] = ({"total": tg["mail_hosts"]["total"], "top": tg["mail_hosts"]["rows"]}
                            if tg["mail_hosts"] else None)
        sh["languages"], sh["scripts"] = tg["languages"], tg["scripts"]
        sh["evaluable"] = tg["evaluable"]
        sh["enrichment"] = ({"label": "model-generated or analyst-supplied, unverified",
                             "sectors": tg["enrichment"]["sectors"], "intents": tg["enrichment"]["intents"],
                             "coverage": {k: v for k, v in tg["enrichment"]["coverage"].items()
                                          if not k.endswith("_imports")}} if en else None)
    rec = a.get("reconciliation")
    sh["stats_reconciliation"] = None if rec is None else [
        {k: r.get(k) for k in ("day", "stats_processed", "stats_requests", "stats_delivered",
                               "activity_processed_messages", "activity_minutes_covered", "activity_count_is",
                               "processed_delta", "comparison")}
        for r in rec["rows"] if r["scope"] == "global"]
    sh["cannot_see"] = _cannot_see(a)
    return sh


def _unique_suffix(case: Case, stamp: str) -> str:
    for n in range(1, 1000):
        sfx = "" if n == 1 else f"_{n:02d}"
        names = (case.results_dir / f"{PREFIX}-{stamp}{sfx}", case.reports_dir / f"{PREFIX}-{stamp}{sfx}.md",
                 case.reports_dir / f"{PREFIX}-{stamp}{sfx}.json")
        if not any(os.path.lexists(p) for p in names):
            return sfx
    raise CaseError(f"too many shareable reports named {PREFIX}-{stamp}; wait a second and run the report again")


def write_outputs(case: Case, con, a: dict, stamp: str, audit_head: tuple[int, str],
                  accept_no_email: bool = False) -> list[Path]:
    """Write the shareable report and its tables, then run the privacy gate over them (a recipient address refuses
    them all and deletes them; a recipient name outside a mask is masked in place). Requires the analysis ``a`` of
    the same connection (its temp tables). Refused, with nothing written, when an activity export has no email column
    and ``accept_no_email`` is false."""
    from valkyrie_ir.sendgrid import analyze, privacy
    missing = exports_without_email(case)
    if missing and not accept_no_email:
        raise CaseError(refusal_without_email(missing, len(missing) == len(analyze._activity_entries(case))))
    top = a["summary"]["top"]
    sh = build(con, a, top, missing)
    s = a["summary"]
    sfx = _unique_suffix(case, stamp)
    res = case.guard_output(case.results_dir / f"{PREFIX}-{stamp}{sfx}")
    res.mkdir(parents=True)
    outs: list[Path] = []
    try:
        na_series = s["series"]["not_evaluable_columns"]
        outs.append(write_query(case, con, res / "minute_series.csv", s["minute_sql"], na_series))
        outs.append(write_csv(case, res / "hourly.csv", s["hourly"], na_series))
        outs.append(write_csv(case, res / "daily.csv", s["daily"], na_series))
        outs.append(write_csv(case, res / "events.csv", sh["events"]))
        outs.append(write_csv(case, res / "exports.csv", sh["exports"] + sh["other_evidence"]))
        outs.append(write_csv(case, res / "empty_minute_ranges_all_exports.csv",
                              a["cross_file"]["combined_empty_minute_ranges"]))
        outs.append(write_csv(case, res / "covered_intervals.csv", a["cross_file"]["covered_intervals"]))
        inv = s["inventories"]
        outs.append(write_query(case, con, res / "originating_ips.csv", sh["_sql"]["originating_ips"],
                                inv["originating_ips"].get("not_evaluable_columns"),
                                inv["originating_ips"].get("empty_columns")))
        outs.append(write_query(case, con, res / "link_domains.csv", inv["link_domains"]["sql"],
                                inv["link_domains"].get("not_evaluable_columns")))
        tg = a.get("targeting")
        if tg:
            outs.append(write_query(case, con, res / "sender_domains.csv", sh["_sql"]["sender_domains"]))
            outs.append(write_query(case, con, res / "organisations.csv", sh["_sql"]["organisations"]))
            outs.append(write_query(case, con, res / "campaigns.csv", sh["_sql"]["campaigns"],
                                    tg["campaigns"].get("not_evaluable_columns")))
            outs.append(write_csv(case, res / "domain_types.csv", tg["domain_types"]))
            for name in ("mailbox_providers", "countries", "locales"):
                outs.append(write_query(case, con, res / f"{name}.csv", tg[name]["sql"],
                                        tg[name].get("not_evaluable_columns")))
            if tg["mail_hosts"]:
                outs.append(write_query(case, con, res / "mail_hosts.csv", tg["mail_hosts"]["sql"]))
            outs.append(write_csv(case, res / "languages.csv", tg["languages"],
                                  (tg.get("not_evaluable_columns") or {}).get("languages")))
            outs.append(write_csv(case, res / "scripts.csv", tg["scripts"]))
            if sh["enrichment"]:
                outs.append(write_csv(case, res / "sectors.csv", sh["enrichment"]["sectors"]))
                outs.append(write_csv(case, res / "intents.csv", sh["enrichment"]["intents"]))
        if sh["stats_reconciliation"] is not None:
            outs.append(write_csv(case, res / "stats_reconciliation.csv", sh["stats_reconciliation"]))
        js = {k: v for k, v in sh.items() if not k.startswith("_")}
        js.update(case_id=privacy.redact(case.data["case_id"]), tool_version=__version__, generated_utc=stamp,
                  audit_head_before_report={"seq": audit_head[0], "hash": audit_head[1]})
        jpath = case.guard_output(case.reports_dir / f"{PREFIX}-{stamp}{sfx}.json")
        with open(jpath, "x", encoding="utf-8") as f:
            json.dump(js, f, indent=2, ensure_ascii=True, default=str)
            f.write("\n")
        outs.append(jpath)
        mpath = case.guard_output(case.reports_dir / f"{PREFIX}-{stamp}{sfx}.md")
        with open(mpath, "x", encoding="utf-8") as f:
            f.write(render_markdown(case, a, sh, stamp, res, audit_head))
        outs.append(mpath)
        a["shareable_privacy_gate"] = analyze.recipient_names(con).gate().check(case, outs, "shareable report")
    except BaseException:
        remove_outputs(case, outs, res)
        raise
    return outs


def remove_outputs(case: Case, paths, res: Path | None = None) -> None:
    """Delete written outputs (and their results folder when empty) after a failure, so that no unrecorded output
    is left behind."""
    for p in map(Path, paths):
        try:
            case.guard_output(p)
            if p.is_file():
                p.unlink()
        except (OSError, CaseError):
            pass
    if res is not None:
        try:
            res.rmdir()
        except OSError:
            pass


# ----- Markdown ------------------------------------------------------------------------------------------------------

def _cnt(v) -> str:
    return "n/a" if v is None else num(v)


def _lb(v, r: dict) -> str:
    if v is None:
        return "n/a"
    return ("≥ " if r.get("records_without_event") else "") + num(v)


def _showing(d: dict, top: int, csv_name: str) -> str:
    return f"Showing {min(top, len(d['top'])):,} of {d['total']:,}; all are in `{csv_name}`."


def render_markdown(case: Case, a: dict, sh: dict, stamp: str, res: Path, audit_head: tuple[int, str]) -> str:
    from valkyrie_ir.sendgrid import privacy
    top = a["summary"]["top"]
    L: list[str] = []
    w = L.append
    w(f"# SendGrid incident summary (shareable): case {code(privacy.redact(a['case_id']), 64)}\n")
    unknown = _unknown_recipients(sh)
    checked = ("" if unknown else ", and every file was checked for recipient addresses and mailbox names before it "
                                  "was kept")
    w(f"Generated {stamp} by valkyrie-ir {__version__} from the hashed exports of this case, for readers outside the "
      f"response team. It holds aggregate figures and indicators only{checked}. Full tables: "
      f"`{res.relative_to(case.root)}/`.\n")
    if unknown:
        w(f"**Recipients unknown:** {unknown}\n")
    w("**It holds:** " + "; ".join(HOLDS) + ".\n")
    w("**It leaves out:** " + "; ".join(LEAVES_OUT) + ".\n")
    fold = ("" if sh.get("recipients_unknown_in_every_export") else
            f" Organisation domains with fewer than {SMALL_GROUP} recipients (each mailbox counted once, whatever its "
            f"'+tag') are counted together in the row `{FOLDED}`.")
    w(f"Domains are defanged (`example[.]com`). `n/a` means a value the exports cannot give (a column they lack, or a "
      f"period no export covers); it is not zero. `≥ N` is a lower bound.{fold}\n")

    w("## 1. Read this first\n")
    L += [f"- {clean(x, 600)}" for x in sh["read_first"]] or ["- No coverage problems were detected."]
    w("")

    w("## 2. Coverage\n")
    L += _table(["Evidence", "Source", "SHA-256", "Parsed", "Rejected", "Requested window (UTC)", "Export cap",
                 "Missing part", "Span of sends or records (UTC)"],
                [[num(x["evidence_id"]), clean(x["source_type"], 40), f"`{x['sha256']}`", num(x["records_parsed"]),
                  num(x["records_rejected"]),
                  f"{x['requested_start_utc'] or '?'} to {x['requested_end_utc'] or '?'}"
                  if x["requested_start_utc"] or x["requested_end_utc"] else "not recorded",
                  {"equal": "reached", "near": "nearly reached", "possible": "possibly reached"}.get(x["cap"],
                                                                                                     "not reached"),
                  clean(x["missing_part"] or "", 30), f"{x['first_utc'] or 'none'} to {x['last_utc'] or 'none'}"]
                 for x in sh["exports"]] or [["none"] + [""] * 8])
    if sh["other_evidence"]:
        w("\nOther evidence (Stats API files, zip containers and members not parsed):\n")
        L += _table(["Evidence", "Source", "Role", "SHA-256"],
                    [[num(x["evidence_id"]), clean(x["source_type"] or "", 40), clean(x["role"] or "", 30),
                      f"`{x['sha256']}`" if x["sha256"] else ""] for x in sh["other_evidence"]])
    ce = sh["cross_export"]
    w("\nTime the exports cover (a period outside it shows n/a in the timeline):\n")
    L += _table(["Evidence", "From (UTC)", "To (UTC)", "Complete", "Bounded by"],
                [[num(i["evidence_id"]), i["from_utc"], i["to_utc"], "yes" if i["complete"] else "no (lower bounds)",
                  clean(i["bounded_by"], 160)] for i in ce["covered_intervals"]] or [["none", "", "", "", ""]])
    gaps = ce["combined_empty_minute_ranges"]
    if gaps:
        shown = sorted(gaps, key=lambda g: (-g["minutes"], g["from_utc"]))[:top]
        w(f"\nMinutes with no sends in any export (longest first). Showing {len(shown):,} of {len(gaps):,}.\n")
        L += _table(["From (UTC)", "To (UTC)", "Minutes"], [[g["from_utc"], g["to_utc"], num(g["minutes"])]
                                                           for g in shown])
    w("")

    w("## 3. Totals and timeline\n")
    t = sh["totals"]
    L += [f"- Records analysed (after removing duplicates across exports): {_cnt(t['records'])}.",
          f"- Span of usable timestamps: {t['first_utc'] or 'none'} to {t['last_utc'] or 'none'} (UTC).",
          f"- Messages: {_cnt(t['messages'])} distinct message IDs; {_cnt(t['messages_processed'])} with a "
          f"'processed' (send) event.",
          f"- Send requests: {_cnt(t['request_keys'])} distinct request keys ({clean(t['request_key_basis'], 80)}).",
          f"- Recipients: {_cnt(t['recipients'])} distinct addresses (not listed); {_cnt(t['recipients_processed'])} "
          f"on 'processed' events."]
    for label, k in (("First", "first_send"), ("Last", "last_send")):
        if sh[k].get("ts_utc"):
            w(f"- {label} send: {sh[k]['ts_utc']} from {code(sh[k]['originating_ip'] or '(empty)', 45)}.")
    if sh["busiest_minute"]:
        w(f"- Busiest minute: {sh['busiest_minute']['minute']} with {num(sh['busiest_minute']['processed'])} sends.")
    rp = sh["recipients_per_request"]
    if rp and rp.get("request_keys"):
        w(f"- Recipients per send request: min {num(rp['min'])}, median {num(rp['median'])}, 90th percentile "
          f"{num(rp['p90'])}, max {num(rp['max'])}.")
    w("\nRecords per event type:\n")
    L += _table(["Event", "Records"],
                [[code(r["event"], 40) if r["event"] in KNOWN_EVENTS else clean(r["event"], 60), num(r["records"])]
                 for r in sh["events"]] or [["none", ""]])

    def cell(v, h):
        if v is None:
            return "n/a"
        return ("≥ " if h.get("records_without_event") or h.get("coverage") != "covered" else "") + num(v)

    def row(h):
        return [cell(h["records"], h), cell(h["processed"], h), cell(h["delivered"], h),
                cell(h["bounced_or_blocked"], h), cell(h["dropped"], h), h.get("coverage") or ""]
    hdr = ["Records", "Processed", "Delivered", "Bounced/blocked", "Dropped", "Coverage"]
    if sh["hourly"] is not None:
        w("\nPer hour (UTC); the per-minute series is in `minute_series.csv`. A period no export covers shows n/a; one "
          "that still holds records (events that trail an export's window) reads 'not covered, has records', with n/a "
          "for every count of 0 and lower bounds (≥) for the others.\n")
        L += _table(["Hour"] + hdr, [[h["hour"]] + row(h) for h in sh["hourly"]] or [["none"] + [""] * 6])
    else:
        w(f"\nPer day (UTC); the hourly series is in `hourly.csv`. Showing {len(sh['daily']):,} of "
          f"{sh['series']['days']:,} days.\n")
        L += _table(["Day"] + hdr, [[h["day"]] + row(h) for h in sh["daily"]] or [["none"] + [""] * 6])
    w("")

    w("## 4. Originating IPs\n")
    ip = sh["originating_ips"]
    if ip["total"]:
        nip = (f" The {ip['values_not_ip_addresses']:,} value(s) of the originating_ip column that are not IP addresses "
               f"are counted in one row and not shown." if ip.get("values_not_ip_addresses") else "")
        w(f"The clients that made the send requests.{nip} {_showing(ip, top, 'originating_ips.csv')}\n")
        L += _table(["IP", "Class", "Processed", "Records", "Messages", "Request keys", "API keys", "First (UTC)",
                     "Last (UTC)"],
                    [[code(r["ip"], 45) if r.get("ip_class") != "not an IP address" else clean(r["ip"], 60),
                      r.get("ip_class", ""), _lb(r["processed"], r), num(r["records"]),
                      _cnt(r["messages"]), _cnt(r["request_keys"]),
                      _cnt(r["api_keys"]) if r["api_keys"] is not None or r.get("api_key_id_values") != "empty in "
                      "every record" else "empty", r["first_utc"], r["last_utc"]] for r in ip["top"][:top]])
    else:
        w("None in the evidence, or no originating_ip column.")
    w("")

    w("## 5. Sender and link domains\n")
    sd = sh.get("sender_domains")
    if sd and sd["total"]:
        w(f"Registrable domains of the From addresses (local parts are never shown; recipient names in a domain are "
          f"masked, and a domain of a recipient organisation with fewer than {SMALL_GROUP} recipients is shown as "
          f"`{SMALL_SENDER}`). {_showing(sd, top, 'sender_domains.csv')}\n")
        L += _table(["Sender domain", "From addresses", "Processed", "Records", "Recipients", "Campaigns",
                     "First (UTC)", "Last (UTC)"],
                    [[defang(r["sender_domain"]) if not r["sender_domain"].startswith(("<", "(")) else
                      code(r["sender_domain"], 80), num(r["from_addresses"]), _lb(r["processed"], r),
                      num(r["records"]), _cnt(r["recipients"]), num(r["campaigns"]), r["first_utc"] or "",
                      r["last_utc"] or ""] for r in sd["top"][:top]])
        w("")
    ld = sh["link_domains"]
    if ld["total"]:
        w(f"Hosts of clicked links (paths and queries are never shown). {_showing(ld, top, 'link_domains.csv')}\n")
        L += _table(["Domain (ASCII)", "Unicode form", "Flags", "Clicks", "Recipients", "First (UTC)", "Last (UTC)"],
                    [[defang(r["url_domain"]), defang(r["url_domain_unicode"]) if r["url_domain_unicode"] else "",
                      clean(r.get("idn_flags") or "", 80), num(r["clicks"]), _cnt(r["recipients"]),
                      r["first_utc"], r["last_utc"]] for r in ld["top"][:top]])
    else:
        w("No clicked links in the evidence, or no url column.")
    w("")

    w("## 6. Recipients (counts and domains only)\n")
    if sh.get("domain_types") is None:
        w("Not evaluable: no activity export.\n")
    elif not sh["evaluable"]["recipients"]:
        w("Not evaluable: the exports have no recipient (email) column.\n")
    else:
        L += _table(["Domain type", "Domains", "Recipients", "Processed", "Delivered", "Bounced/blocked", "Opened",
                     "Clicked"],
                    [[clean(r["domain_type"], 60), num(r["domains"]), num(r["recipients"]), _lb(r["processed"], r),
                      _lb(r["delivered"], r), _lb(r["bounced_or_blocked"], r), _lb(r["openers"], r),
                      _lb(r["clickers"], r)] for r in sh["domain_types"]] or [["none"] + [""] * 7])
        org = sh["organisations"]
        w(f"\nOrganisation domains (subdomains folded; consumer and ISP mailbox domains excluded), by recipients. "
          f"Organisation domains with fewer than {SMALL_GROUP} recipients are counted together in `{FOLDED}`. "
          f"{_showing(org, top, 'organisations.csv')}\n")
        L += _table(["Domain", "Organisations", "Type", "Recipients", "Processed", "Delivered", "Opened", "Clicked",
                     "Country", "Mail host", "Sector (enrichment)"],
                    [[code(r["org_domain"], 60) if r["org_domain"] == FOLDED else defang(r["org_domain"]),
                      num(r["organisations"]), clean(r["domain_type"] or "", 40), num(r["recipients"]),
                      _lb(r["processed"], r), _lb(r["delivered"], r), _lb(r["openers"], r), _lb(r["clickers"], r),
                      clean(r["country"] or "", 60), clean(r["mail_host"] or "", 60), clean(r["sector"] or "", 60)]
                     for r in org["top"][:top]] or [["none"] + [""] * 10])
        mp = sh["mailbox_providers"]
        if mp["total"]:
            w(f"\nConsumer and ISP mailbox providers. {_showing(mp, top, 'mailbox_providers.csv')}\n")
            L += _table(["Provider", "Kind", "Domains", "Recipients", "Processed", "Delivered"],
                        [[clean(r["provider"], 60), clean(r["kind"], 30), num(r["domains"]), num(r["recipients"]),
                          _lb(r["processed"], r), _lb(r["delivered"], r)] for r in mp["top"][:top]])
        co = sh["countries"]
        w(f"\nCountries inferred from recipient domains (a country-code TLD or a national mailbox provider). "
          f"{_showing(co, top, 'countries.csv')}\n")
        L += _table(["Country", "Basis", "Domains", "Recipients", "Processed", "Delivered", "Clicked"],
                    [[clean(r["country"], 60), clean(r["basis"], 60), num(r["domains"]), num(r["recipients"]),
                      _lb(r["processed"], r), _lb(r["delivered"], r), _lb(r["clickers"], r)]
                     for r in co["top"][:top]] or [["none"] + [""] * 6])
        if sh["mail_hosts"]:
            mh = sh["mail_hosts"]
            w(f"\nMail hosting, from the MX hosts SendGrid recorded. {_showing(mh, top, 'mail_hosts.csv')}\n")
            L += _table(["Mail host", "Domains", "Recipients", "Delivered"],
                        [[clean(r["mail_host"], 60), num(r["domains"]), num(r["recipients"]), _lb(r["delivered"], r)]
                         for r in mh["top"][:top]])
    w("")

    w("## 7. Campaigns\n")
    camps = sh.get("campaigns")
    if not camps or not sh["evaluable"]["campaigns"]:
        w("Not evaluable: the exports have neither a subject nor a From column.\n")
    else:
        en = sh.get("enrichment") is not None
        w(f"Messages grouped by normalised sender and subject (a heuristic; the subjects themselves are in the full "
          f"report only). The key is a hash of the masked grouping, so it identifies a campaign across reports "
          f"without revealing its subject. Language is a heuristic guess from the subject"
          + (", Intent a model's or analyst's label from a fixed list (unverified)" if en else "")
          + f". {_showing(camps, top, 'campaigns.csv')}\n")
        hdr = ["ID", "Key", "Sender domain", "Language", "Script", "Processed", "Recipients", "Domains", "Delivered",
               "Bounced/blocked", "Opened", "Clicked", "First send (UTC)", "Last send (UTC)"] + (["Intent"] if en else [])
        L += _table(hdr, [[r["campaign_id"], f"`{r['campaign_key']}`",
                           code(r["sender_domain"], 90) if r["sender_domain"].startswith(("<", "(")) else
                           defang(r["sender_domain"]),
                           f"{clean(r['language'] or r['lang'], 30)} ({clean(r['lang_confidence'], 10)})",
                           clean(r["script"] or "", 30), _lb(r["processed"], r), _cnt(r["recipients"]),
                           _cnt(r["recipient_domains"]), _lb(r["delivered"], r), _lb(r["bounced_or_blocked"], r),
                           _lb(r["openers"], r), _lb(r["clickers"], r), r["first_processed_utc"] or "",
                           r["last_processed_utc"] or ""] + ([clean(r.get("enriched_intent") or "", 40)] if en else [])
                          for r in camps["top"][:top]] or [["none"] + [""] * (len(hdr) - 1)])
    w("")

    w("## 8. Languages and scripts\n")
    if sh.get("languages") is not None:
        L += _table(["Language", "Code", "Campaigns", "Processed", "Recipients", "Confidence"],
                    [[clean(r["language"] or r["lang"], 40), clean(r["lang"], 10), num(r["campaigns"]),
                      _lb(r["processed"], r), _cnt(r["recipients"]), clean(r["confidence"] or "", 30)]
                     for r in sh["languages"]] or [["none"] + [""] * 5])
        w("")
        L += _table(["Script", "Campaigns", "Processed"],
                    [[clean(r["script"], 60), num(r["campaigns"]), _lb(r["processed"], r)] for r in sh["scripts"]]
                    or [["none", "", ""]])
        lo = sh["locales"]
        w(f"\nLanguage by recipient country. {_showing(lo, top, 'locales.csv')}\n")
        L += _table(["Language", "Country", "Recipients", "Processed"],
                    [[clean(r["language"] or r["lang"], 40), clean(r["country"], 60), _cnt(r["recipients"]),
                      _lb(r["processed"], r)] for r in lo["top"][:top]] or [["none", "", "", ""]])
    w("")

    w("## 9. Enrichment labels (unverified)\n")
    en = sh.get("enrichment")
    if not en:
        w("No enrichment has been imported.\n")
    else:
        w("Labels from fixed vocabularies, written by a language model or an analyst and not verified. Free-text "
          "answers (organisation names, descriptions, translations, notes) are in the full report only.\n")
        L += _table(["Sector", "Organisation domains", "Recipients", "Processed", "Clicked"],
                    [[clean(r["sector"], 80), num(r["org_domains"]), num(r["recipients"]), _lb(r["processed"], r),
                      _lb(r["clickers"], r)] for r in en["sectors"]] or [["none", "", "", "", ""]])
        w("")
        L += _table(["Intent", "Campaigns", "Processed"],
                    [[clean(r["intent"], 60), num(r["campaigns"]), _lb(r["processed"], r)] for r in en["intents"]]
                    or [["none", "", ""]])
        w("")

    w("## 10. Comparison with SendGrid statistics\n")
    rec = sh["stats_reconciliation"]
    if rec is None:
        w("No Stats API output is in the case.\n")
    else:
        L += _table(["Day", "Stats processed", "Exports: processed messages", "Delta", "Comparison"],
                    [[r["day"], _cnt(r["stats_processed"]),
                      "n/a" if r["activity_processed_messages"] is None else
                      ("≥ " if r["activity_count_is"] == "lower bound" else "") + num(r["activity_processed_messages"]),
                      "" if r["processed_delta"] is None else
                      ("≤ " if r["activity_count_is"] == "lower bound" else "") + num(r["processed_delta"]),
                      clean(r["comparison"] or "", 300)] for r in rec] or [["none", "", "", "", ""]])
    w("")

    w("## 11. What the evidence cannot show\n")
    L += [f"- {clean(x, 600)}" for x in sh["cannot_see"]]
    w("")

    w("## 12. Method\n")
    L += [
        "- Built by valkyrie-ir from the same analysis as the full triage report of this run; the full report, its "
        "tables and the evidence stay with the response team.",
        f"- Organisation domains (recipient domains that are not consumer or ISP mailbox domains, with their "
        f"subdomains) with fewer than {SMALL_GROUP} recipients are folded into `{FOLDED}`; a sender domain that is "
        f"one of them is shown as `{SMALL_SENDER}`.",
        "- Every output was checked by the privacy gate before it was hashed into the audit log: a recipient address "
        "in any spelling refuses the report, and a recipient name outside a mask is masked.",
        f"- Audit chain head when this report was generated: entry {audit_head[0]}, hash `{audit_head[1]}`.",
    ]
    return "\n".join(L) + "\n"
