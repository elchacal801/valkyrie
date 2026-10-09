"""Restricted export of recipient addresses: the only place valkyrie-ir writes them out.

The files are personal data of third parties. They are written only on explicit request, into a new folder
``analysis/valkyrie/restricted/recipients-<time>/`` with owner-only permissions (directory 0700, files 0600), and
every file is hashed into the audit log. ``restricted/`` and the folder must be real directories: a symbolic link
there is refused, never followed. Cells a spreadsheet could read as a formula are neutralised, and control and format
characters are replaced, the same as in the shareable CSV tables. On Windows, os.chmod only sets the read-only
flag, so the folder keeps the access rights it inherits from the case folder.

From addresses that are also recipient addresses in the case are listed here in full
(``senders_also_recipients.csv``); shareable outputs show them as ``<recipient address>@<domain>``.

``retire`` deletes one such folder once it is no longer needed; the deletion is recorded in the audit log, after
which ``verify`` no longer expects the files. The addresses stay in the evidence and in the store.
"""

import os
import stat
from pathlib import Path

from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.hashing import sha256_file

TS = "strftime({c}, '%Y-%m-%dT%H:%M:%SZ')"
EARLIEST = 1000

FILES = {
    "recipients.csv": "every recipient address with its domain classification, outcomes and campaigns",
    "clicked.csv": "recipients with at least one click event, with the clicked link domains",
    "campaign_recipients.csv": "one row per campaign and recipient",
    "earliest_recipients.csv": f"the first {EARLIEST:,} 'processed' events in time order (possible test addresses)",
    "repeat_recipients.csv": "recipients sent more than one message, most first",
    "senders_also_recipients.csv": "From addresses that are also recipient addresses in the case (shareable outputs "
                                   "show them as '<recipient address>@<domain>')",
}


def build_recipient_addresses(con) -> None:
    """Create vk_rcpt_addr(addr, bkey): every recipient address in the case, normalised like a From address (Unicode
    NFC; lower case; trailing dots removed; 'mailto:' dropped; '(at)', '&#64;', '%40', '＠' and '﹫' read as '@'; a
    display name stripped; an internationalised domain in its IDNA ASCII form), and the mailbox it delivers to (bkey:
    without a '+tag'). Requires analyze.prepare() on ``con``."""
    con.execute("CREATE OR REPLACE TEMP VIEW vk_rcpt_addr AS SELECT addr, bkey FROM vk_recipients")


def _cell_macros(con) -> None:
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_cell0(s) AS
                   regexp_replace(regexp_replace(CAST(s AS VARCHAR), '[\\p{Cc}\\p{Cf}\\x{2028}\\x{2029}]', ' ', 'g'),
                                  '([;,])(\\s*)([=+@-])', '\\1\\2''\\3', 'g')""")
    con.execute("CREATE OR REPLACE TEMP MACRO vk_cell(s) AS regexp_replace(vk_cell0(s), '^([=+@-])', '''\\1')")


def _queries(ev: bool, mid: bool) -> dict[str, str]:
    """Event counts are empty (NULL) when no export has an event column or when none of a row's records has one;
    records_without_event shows when a count is a lower bound. messages is empty when no export has a message_id
    column; records_without_message_id shows when it is a lower bound."""
    def f(cond: str) -> str:
        if not ev:
            return "NULL"
        return (f"CASE WHEN count(*) FILTER (WHERE event IS NULL) = count(*) THEN NULL "
                f"ELSE count(*) FILTER (WHERE {cond}) END")
    rwe = "count(*) FILTER (WHERE event IS NULL) AS records_without_event"
    msgs = "count(DISTINCT message_id) FILTER (WHERE message_id <> '')" if mid else "CAST(NULL AS BIGINT)"
    rwm = "count(*) FILTER (WHERE coalesce(message_id, '') = '') AS records_without_message_id"
    return {
        "recipients.csv": f"""
            WITH r AS (
                SELECT email, min(email_domain) AS domain,
                       {f("event = 'processed'")} AS sends,
                       {msgs} AS messages, count(*) AS records, {rwe}, {rwm},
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
                   d.domain_type, d.country, d.country_basis, r.sends, r.messages, r.records,
                   r.records_without_event, r.records_without_message_id, r.campaigns,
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
                   {f("event = 'click'")} AS clicks, count(*) AS records, {rwe},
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
        "senders_also_recipients.csv": f"""
            WITH fr AS (SELECT from_addr, addr AS shown, bkey AS addr FROM vk_from_map
                        WHERE is_recipient AND bkey IN (SELECT bkey FROM vk_rcpt_addr)),
                 x AS (SELECT s.from_addr, fr.addr, fr.shown, s.event, s.message_id, s.ts_utc, s.email, r.bkey AS rkey,
                              c.campaign_id, c.campaign_key
                       FROM sg_ev s JOIN fr USING (from_addr) LEFT JOIN vk_rcpt_norm r USING (email)
                            LEFT JOIN vk_cev c USING (evidence_id, ordinal))
            SELECT vk_cell(min(shown)) AS from_address, count(DISTINCT from_addr) AS from_values,
                   vk_cell(min(from_addr)) AS example_from_value, count(*) AS records, {rwe}, {rwm},
                   {msgs} AS messages,
                   {f("event = 'processed'")} AS sends,
                   count(DISTINCT email) FILTER (WHERE email <> '') AS recipients,
                   count(*) FILTER (WHERE rkey = addr) AS records_sent_to_this_address,
                   string_agg(DISTINCT campaign_id, ';' ORDER BY campaign_id) AS campaign_ids,
                   string_agg(DISTINCT campaign_id || '=' || campaign_key, ';'
                              ORDER BY campaign_id || '=' || campaign_key) AS campaign_keys,
                   strftime(min(ts_utc), '%Y-%m-%dT%H:%M:%SZ') AS first_utc,
                   strftime(max(ts_utc), '%Y-%m-%dT%H:%M:%SZ') AS last_utc
            FROM x GROUP BY addr ORDER BY records DESC, min(shown), addr""",
    }


def _sql_path(p: Path) -> str:
    return "'" + str(p).replace("'", "''") + "'"


def export(case: Case, con, avail: dict, stamp: str) -> list[Path]:
    """Write the restricted files. Requires analyze.prepare() and targeting.build() on ``con``."""
    from valkyrie_ir.sendgrid.enrich import new_dir, real_dir

    if avail["email"]["state"] == "none":
        raise CaseError("the exports have no recipient (email) column, so there are no addresses to export")
    base = case.analysis_dir / "restricted"
    old = os.umask(0o077)
    written: list[Path] = []
    out_dir = None
    try:
        real_dir(case, base, mode=0o700)
        os.chmod(base, stat.S_IRWXU)
        out_dir = new_dir(case, base, "recipients-", stamp, mode=0o700)
        _cell_macros(con)
        build_recipient_addresses(con)
        for name, sql in _queries(avail["event"]["state"] != "none", avail["message_id"]["state"] != "none").items():
            path = case.guard_output(out_dir / name)
            written.append(path)
            con.execute(f"COPY ({sql}) TO {_sql_path(path)} (FORMAT csv, HEADER true, DELIMITER ',')")
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        readme = case.guard_output(out_dir / "README.txt")
        written.append(readme)
        with open(readme, "x", encoding="utf-8") as f:
            f.write("RESTRICTED: these files list recipient e-mail addresses (personal data of third parties).\n"
                    "Keep them inside the case, share them only with people who need them (for example for "
                    "breach notification), and delete copies when they are no longer needed. To delete this "
                    "folder and record the deletion in the audit log, run "
                    "'valkyrie-ir sendgrid recipients CASE --delete FOLDER'.\n\n")
            for name, what in FILES.items():
                f.write(f"{name}: {what}.\n")
            f.write("\nCampaign IDs (C0001 ...) match the triage report made from the same evidence; they are "
                    "renumbered when evidence is added. Campaign keys (campaign_key, and 'ID=key' pairs in "
                    "campaign_keys) are hashes of the campaign's grouping sender (sender_key in the report's "
                    "campaigns.csv, recipient details masked) and subject template, so they link these files to later "
                    "reports unless added evidence changes that grouping. Counts that need the event column are empty "
                    "for a row none of whose records has one (records_without_event counts them; a count next to such "
                    "records is a lower bound), and messages is empty when no export has a message_id column. Cells "
                    "that a spreadsheet could read as a formula start with an apostrophe.\n")
        os.chmod(readme, stat.S_IRUSR | stat.S_IWUSR)
    except BaseException:
        for p in written:
            try:
                os.remove(p)
            except OSError:
                pass
        if out_dir is not None:
            try:
                out_dir.rmdir()
            except OSError:
                pass
        raise
    finally:
        os.umask(old)
    return written


def retire(case: Case, directory, recorded: dict[str, str], deleted: list[dict]) -> Path:
    """Delete one restricted export folder made by ``export``. ``recorded`` maps every file a 'sendgrid recipients'
    audit entry recorded (case-relative path) to its SHA-256. The folder must hold only those files; each one is
    hashed, then removed, and appended to ``deleted`` as {path, sha256, recorded_sha256} (sha256 is None for a file
    that was already gone). Nothing is deleted when a check fails. Returns the folder."""
    from valkyrie_ir.sendgrid.enrich import real_dir

    base = case.analysis_dir / "restricted"
    p = Path(directory)
    if not p.is_absolute() and not p.exists() and (case.root / p).exists():
        p = case.root / p
    d = base / Path(os.path.abspath(p)).name
    if not d.name.startswith("recipients-") or os.path.realpath(p) != os.path.realpath(d):
        raise CaseError(f"{directory} is not a restricted export of this case (expected {base}/recipients-<time>)")
    real_dir(case, d, create=False)
    prefix = case.rel(d) + "/"
    files = {path: sha for path, sha in recorded.items() if path.startswith(prefix)}
    if not files:
        raise CaseError(f"no 'sendgrid recipients' audit entry recorded files in {d}; only a restricted export made "
                        f"by valkyrie-ir can be deleted this way")
    present = sorted(os.scandir(d), key=lambda e: e.name)
    extra = [e.name for e in present if case.rel(d / e.name) not in files or not e.is_file(follow_symlinks=False)]
    if extra:
        raise CaseError(f"{d} holds entries that no audit entry recorded ({', '.join(extra[:10])}); move them out "
                        f"first. Nothing was deleted.")
    names = {e.name for e in present}
    for path, sha in sorted(files.items()):
        if Path(path).name not in names:
            deleted.append({"path": path, "sha256": None, "recorded_sha256": sha})
    for e in present:
        path = case.rel(d / e.name)
        now = sha256_file(Path(e.path))[0]
        os.remove(e.path)
        deleted.append({"path": path, "sha256": now, "recorded_sha256": files[path]})
    os.rmdir(d)
    return d
