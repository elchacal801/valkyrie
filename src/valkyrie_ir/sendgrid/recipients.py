"""Restricted export of recipient addresses: the only place valkyrie-ir writes them out.

The files are personal data of third parties. They are written only on explicit request, into
``analysis/valkyrie/restricted/`` with owner-only permissions (directory 0700, files 0600), and every file is hashed
into the audit log. On Windows, os.chmod only sets the read-only flag, so the folder keeps the access rights it
inherits from the case folder. Cells a spreadsheet could read as a formula are neutralised, and control and format
characters are replaced, the same as in the shareable CSV tables.
"""

import os
import stat
from pathlib import Path

from valkyrie_ir.case import Case, CaseError

TS = "strftime({c}, '%Y-%m-%dT%H:%M:%SZ')"
EARLIEST = 1000

FILES = {
    "recipients.csv": "every recipient address with its domain classification, outcomes and campaigns",
    "clicked.csv": "recipients with at least one click event, with the clicked link domains",
    "campaign_recipients.csv": "one row per campaign and recipient",
    "earliest_recipients.csv": f"the first {EARLIEST:,} 'processed' events in time order (possible test addresses)",
    "repeat_recipients.csv": "recipients sent more than one message, most first",
    "senders.csv": "From addresses that are also recipient addresses in the case (shown as "
                   "'<recipient address>@domain' in the shareable outputs), with their sends and campaigns",
}


def _cell_macros(con) -> None:
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_cell0(s) AS
                   regexp_replace(regexp_replace(CAST(s AS VARCHAR), '[\\p{Cc}\\p{Cf}\\x{2028}\\x{2029}]', ' ', 'g'),
                                  '([;,])(\\s*)([=+@-])', '\\1\\2''\\3', 'g')""")
    con.execute("CREATE OR REPLACE TEMP MACRO vk_cell(s) AS regexp_replace(vk_cell0(s), '^([=+@-])', '''\\1')")


def _queries(ev: bool) -> dict[str, str]:
    f = (lambda cond: f"count(*) FILTER (WHERE {cond})") if ev else (lambda cond: "NULL")
    return {
        "recipients.csv": f"""
            WITH r AS (
                SELECT email, min(email_domain) AS domain,
                       {f("event = 'processed'")} AS sends,
                       count(DISTINCT message_id) FILTER (WHERE message_id <> '') AS messages,
                       count(DISTINCT cid) AS campaigns,
                       string_agg(DISTINCT campaign_id, ';' ORDER BY campaign_id) AS campaign_ids,
                       string_agg(DISTINCT campaign_id || '=' || campaign_key, ';'
                                  ORDER BY campaign_id || '=' || campaign_key) AS campaign_keys,
                       {f("event = 'delivered'")} AS delivered,
                       {f("event IN ('bounce', 'blocked')")} AS bounced_or_blocked,
                       {f("event = 'dropped'")} AS dropped, {f("event = 'deferred'")} AS deferred,
                       {f("event = 'open'")} AS opens, {f("event = 'click'")} AS clicks,
                       {f("event = 'spamreport'")} AS spam_reports,
                       {f("event IN ('unsubscribe', 'group_unsubscribe')")} AS unsubscribes,
                       min(ts_utc) FILTER (WHERE event = 'processed') AS first_send,
                       min(ts_utc) FILTER (WHERE event = 'click') AS first_click,
                       max(ts_utc) AS last_event,
                       arg_min(record_id, (ts_utc, evidence_id, ordinal)) AS first_record_id,
                       min(dn) AS dn
                FROM vk_cev WHERE email <> '' GROUP BY email)
            SELECT vk_cell(r.email) AS email, vk_cell(r.domain) AS domain, vk_cell(d.org_domain) AS org_domain,
                   d.domain_type, d.country, d.country_basis, r.sends, r.messages, r.campaigns,
                   r.campaign_ids, r.campaign_keys, r.delivered, r.bounced_or_blocked, r.dropped, r.deferred, r.opens,
                   r.clicks,
                   r.spam_reports, r.unsubscribes, {TS.format(c='r.first_send')} AS first_send_utc,
                   {TS.format(c='r.first_click')} AS first_click_utc, {TS.format(c='r.last_event')} AS last_event_utc,
                   r.first_record_id
            FROM r LEFT JOIN vk_dom d ON d.domain = r.dn ORDER BY r.email""",
        "clicked.csv": """
            SELECT vk_cell(email) AS email, vk_cell(min(email_domain)) AS domain, count(*) AS clicks,
                   strftime(min(ts_utc), '%Y-%m-%dT%H:%M:%SZ') AS first_click_utc,
                   strftime(max(ts_utc), '%Y-%m-%dT%H:%M:%SZ') AS last_click_utc,
                   vk_cell(string_agg(DISTINCT url_domain, ';' ORDER BY url_domain)) AS link_domains,
                   string_agg(DISTINCT campaign_id, ';' ORDER BY campaign_id) AS campaign_ids,
                   string_agg(DISTINCT campaign_id || '=' || campaign_key, ';'
                              ORDER BY campaign_id || '=' || campaign_key) AS campaign_keys,
                   arg_min(record_id, (ts_utc, evidence_id, ordinal)) AS first_click_record_id
            FROM vk_cev WHERE event = 'click' AND email <> '' GROUP BY email ORDER BY min(ts_utc) NULLS LAST, email""",
        "campaign_recipients.csv": f"""
            SELECT campaign_id, campaign_key, vk_cell(email) AS email, vk_cell(min(email_domain)) AS domain,
                   {f("event = 'processed'")} AS sends, {f("event = 'delivered'")} AS delivered,
                   {f("event IN ('bounce', 'blocked', 'dropped')")} AS failed, {f("event = 'open'")} AS opens,
                   {f("event = 'click'")} AS clicks,
                   strftime(min(ts_utc) FILTER (WHERE event = 'processed'), '%Y-%m-%dT%H:%M:%SZ') AS first_send_utc
            FROM vk_cev WHERE email <> '' GROUP BY campaign_id, campaign_key, email ORDER BY campaign_id, email""",
        "earliest_recipients.csv": f"""
            SELECT strftime(ts_utc, '%Y-%m-%dT%H:%M:%SZ') AS ts_utc, vk_cell(email) AS email,
                   vk_cell(email_domain) AS domain, campaign_id, campaign_key,
                   vk_cell(originating_ip) AS originating_ip,
                   evidence_id, ordinal, record_id
            FROM vk_cev WHERE event = 'processed' AND email <> '' AND ts_utc IS NOT NULL
            ORDER BY ts_utc, evidence_id, ordinal LIMIT {EARLIEST}""",
        "repeat_recipients.csv": """
            SELECT vk_cell(email) AS email, vk_cell(min(email_domain)) AS domain, count(*) AS sends,
                   count(DISTINCT cid) AS campaigns,
                   strftime(min(ts_utc), '%Y-%m-%dT%H:%M:%SZ') AS first_send_utc,
                   strftime(max(ts_utc), '%Y-%m-%dT%H:%M:%SZ') AS last_send_utc
            FROM vk_cev WHERE event = 'processed' AND email <> '' GROUP BY email HAVING count(*) > 1
            ORDER BY sends DESC, min(ts_utc) NULLS LAST, email""",
        "senders.csv": f"""
            SELECT vk_cell(f.addr) AS from_address, vk_cell(split_part(f.addr, '@', 2)) AS domain,
                   count(*) AS records, {f("e.event = 'processed'")} AS sends,
                   count(DISTINCT e.email) FILTER (WHERE e.email <> '') AS recipients,
                   count(*) FILTER (WHERE e.email = f.addr) AS records_to_this_address,
                   string_agg(DISTINCT e.campaign_id || '=' || e.campaign_key, ';'
                              ORDER BY e.campaign_id || '=' || e.campaign_key) AS campaign_keys,
                   strftime(min(e.ts_utc), '%Y-%m-%dT%H:%M:%SZ') AS first_utc,
                   strftime(max(e.ts_utc), '%Y-%m-%dT%H:%M:%SZ') AS last_utc
            FROM vk_cev e JOIN vk_from_map f ON f.from_addr = e.from_addr
            WHERE f.is_recipient GROUP BY f.addr ORDER BY f.addr""",
    }


def _sql_path(p: Path) -> str:
    return "'" + str(p).replace("'", "''") + "'"


def export(case: Case, con, avail: dict, stamp: str) -> list[Path]:
    """Write the restricted files. Requires analyze.prepare() and targeting.build() on ``con``."""
    if avail["email"]["state"] == "none":
        raise CaseError("the exports have no recipient (email) column, so there are no addresses to export")
    base = case.guard_output(case.analysis_dir / "restricted")
    out_dir = case.guard_output(base / f"recipients-{stamp}")
    if out_dir.exists():
        raise CaseError(f"{out_dir} already exists; refusing to overwrite it")
    old = os.umask(0o077)
    written: list[Path] = []
    try:
        base.mkdir(mode=0o700, exist_ok=True)
        os.chmod(base, stat.S_IRWXU)
        out_dir.mkdir(mode=0o700)
        _cell_macros(con)
        for name, sql in _queries(avail["event"]["state"] != "none").items():
            path = case.guard_output(out_dir / name)
            written.append(path)
            con.execute(f"COPY ({sql}) TO {_sql_path(path)} (FORMAT csv, HEADER true, DELIMITER ',')")
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        readme = case.guard_output(out_dir / "README.txt")
        written.append(readme)
        with open(readme, "w", encoding="utf-8") as f:
            f.write("RESTRICTED: these files list recipient e-mail addresses (personal data of third parties).\n"
                    "Keep them inside the case, share them only with people who need them (for example for "
                    "breach notification), and delete copies when they are no longer needed.\n\n")
            for name, what in FILES.items():
                f.write(f"{name}: {what}.\n")
            f.write("\nCampaign IDs (C0001 ...) match the triage report made from the same evidence; they are "
                    "renumbered when evidence is added. Campaign keys (campaign_key, and 'ID=key' pairs in "
                    "campaign_keys) are hashes of the campaign's normalised sender and subject template, so they "
                    "link these files to later reports unless added evidence changes that grouping. Cells that a "
                    "spreadsheet could read as a formula start with an apostrophe.\n")
        os.chmod(readme, stat.S_IRUSR | stat.S_IWUSR)
    except BaseException:
        for p in written:
            try:
                os.remove(p)
            except OSError:
                pass
        try:
            out_dir.rmdir()
        except OSError:
            pass
        raise
    finally:
        os.umask(old)
    return written
