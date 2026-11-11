"""Restricted export: the only place valkyrie-ir writes out recipient addresses, and the personal data and secrets
of the account that no other output holds.

The files are personal data of third parties. They are written only on explicit request, into a new folder
``analysis/valkyrie/restricted/recipients-<time>/`` with owner-only permissions (directory 0700, files 0600), and
every file is hashed into the audit log. ``restricted/`` and the folder must be real directories: a symbolic link
there is refused, never followed. Cells a spreadsheet could read as a formula are neutralized, and control and format
characters are replaced, the same as in the shareable CSV tables. On Windows, os.chmod only sets the read-only
flag, so the folder keeps the access rights it inherits from the case folder.

The CSV files are written from Python (``write_query_csv``), each through ``Case.guard_output``; the store
connection that reads them can write no file. Their format: a header line, a comma between fields, a line feed after
every line, an empty field for NULL, ``true`` and ``false`` for booleans, and a field in double quotes (a quote inside
doubled) when it is empty or holds a comma, a double quote, a line feed, a carriage return or ``#``.

From addresses that are also recipient addresses in the case are listed here in full
(``senders_also_recipients.csv``); shareable outputs show them as ``<recipient address>@<domain>``. Every From
address is listed with the form the shareable outputs show it in (``senders.csv``), since a local part that holds a
recipient's name is masked there.

A file whose rows need a column that no export has (clicks and sends need the event column) is written with its
header only, and README.txt says so; when only some exports have the column, README.txt says the file is a lower
bound and which evidence it leaves out.

The packs add their own files (``restricted_files``): the Email Logs pack the recipients of its searches, and the
account configuration pack the personal data of the account's users, its sender identities and its secrets (invite
tokens, download links, full webhook URLs), which no other output holds. ``restricted_notice`` says which of these a
folder holds.

``retire`` deletes one such folder once it is no longer needed; the deletion is recorded in the audit log, after
which ``verify`` no longer expects the files. The addresses, and the account data of configuration snapshots, stay in
the evidence and in the store.
"""

import os
import re
import stat
from pathlib import Path

from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.hashing import sha256_file
from valkyrie_ir.sendgrid.analyze import RCPT_MASK

TS = "strftime({c}, '%Y-%m-%dT%H:%M:%SZ')"
EARLIEST = 1000

FILES = {
    "recipients.csv": "every recipient address with its domain classification, outcomes and campaigns",
    "clicked.csv": "recipients with at least one click event, with the clicked link domains",
    "campaign_recipients.csv": "one row per campaign and recipient",
    "earliest_recipients.csv": f"the first {EARLIEST:,} 'processed' events in time order (possible test addresses)",
    "repeat_recipients.csv": "recipients sent more than one message, most first (messages counted per message ID, or "
                             "per 'processed' record without one, or per record when an export has neither column)",
    "senders_also_recipients.csv": "From addresses that are also recipient addresses in the case (shareable outputs "
                                   "show them as '<recipient address>@<domain>')",
    "senders.csv": "every From address as normalized, with the form shareable outputs show it in (recipient names "
                   "in the local part and domain masked)",
}
# Files whose rows need the event column: (what cannot be told without it).
NEEDS_EVENT = {"clicked.csv": "click events", "earliest_recipients.csv": "'processed' (send) events"}


def build_recipient_addresses(con) -> None:
    """Create vk_rcpt_addr(addr, bkey): every recipient address in the case, normalized like a From address (Unicode
    NFC; lower case; trailing dots removed; 'mailto:' dropped; '(at)', '&#64;', '%40', '＠' and '﹫' read as '@'; a
    display name stripped; an internationalized domain in its IDNA ASCII form), and the mailbox it delivers to (bkey:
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
                       arg_min(record_id, (ts_utc, record_id)) AS first_record_id,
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
                   arg_min(record_id, (ts_utc, record_id)) AS first_click_record_id
            FROM vk_cev WHERE event = 'click' AND email <> '' GROUP BY email ORDER BY min(ts_utc) NULLS LAST, email""",
        "campaign_recipients.csv": f"""
            SELECT campaign_id, campaign_key, vk_cell(email) AS email, vk_cell(min(email_domain)) AS domain,
                   {f("event = 'processed'")} AS sends, {f("event = 'delivered'")} AS delivered,
                   {f("event IN ('bounce', 'blocked', 'dropped')")} AS failed, {f("event = 'open'")} AS opens,
                   {f("event = 'click'")} AS clicks, count(*) AS records, {rwe},
                   strftime(min(ts_utc) FILTER (WHERE event = 'processed'), '%Y-%m-%dT%H:%M:%SZ') AS first_send_utc
            FROM vk_cev WHERE email <> '' GROUP BY campaign_id, campaign_key, email ORDER BY campaign_id, email""",
        "earliest_recipients.csv": f"""
            WITH w AS (SELECT email, count(*) FILTER (WHERE event IS NULL) AS rwe FROM vk_cev WHERE email <> ''
                       GROUP BY 1)
            SELECT strftime(e.ts_utc, '%Y-%m-%dT%H:%M:%SZ') AS ts_utc, vk_cell(e.email) AS email,
                   vk_cell(e.email_domain) AS domain, e.campaign_id, e.campaign_key,
                   vk_cell(e.originating_ip) AS originating_ip,
                   e.evidence_id, e.ordinal, e.record_id, w.rwe AS recipient_records_without_event
            FROM vk_cev e JOIN w USING (email)
            WHERE e.event = 'processed' AND e.email <> '' AND e.ts_utc IS NOT NULL
            ORDER BY e.ts_utc, e.record_id LIMIT {EARLIEST}""",
        "repeat_recipients.csv": f"""
            WITH u AS (SELECT email, count(*) AS messages FROM vk_rcpt_unit GROUP BY 1),
            c AS (SELECT email, min(email_domain) AS domain, {f("event = 'processed'")} AS sends, count(*) AS records,
                         {rwe}, {rwm}, count(DISTINCT cid) AS campaigns,
                         min(ts_utc) FILTER (WHERE event = 'processed') AS fs, max(ts_utc) FILTER (WHERE event = 'processed') AS ls,
                         min(ts_utc) AS fa, max(ts_utc) AS la
                  FROM vk_cev WHERE email <> '' GROUP BY 1)
            SELECT vk_cell(u.email) AS email, vk_cell(c.domain) AS domain, u.messages, c.sends, c.records,
                   c.records_without_event, c.records_without_message_id, c.campaigns,
                   {TS.format(c='c.fs')} AS first_send_utc, {TS.format(c='c.ls')} AS last_send_utc,
                   {TS.format(c='c.fa')} AS first_record_utc, {TS.format(c='c.la')} AS last_record_utc
            FROM u JOIN c USING (email) WHERE u.messages > 1
            ORDER BY u.messages DESC, coalesce(c.fs, c.fa) NULLS LAST, u.email""",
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
        "senders.csv": f"""
            WITH x AS (SELECT s.from_addr, f.addr, f.bkey, f.is_recipient, f.sender, s.event, s.message_id,
                              c.campaign_id, c.campaign_key
                       FROM sg_ev s JOIN vk_from_map f USING (from_addr)
                            LEFT JOIN vk_cev c USING (evidence_id, ordinal))
            SELECT vk_cell(CASE WHEN addr <> '' THEN addr ELSE min(from_addr) END) AS from_address,
                   vk_cell(CASE WHEN bool_or(is_recipient) THEN '{RCPT_MASK}@' || split_part(addr, '@', 2)
                                ELSE min(sender) END) AS shown_as,
                   bool_or(is_recipient) AS also_a_recipient, count(DISTINCT from_addr) AS from_values,
                   count(*) AS records, {rwe}, {msgs} AS messages, {f("event = 'processed'")} AS sends,
                   string_agg(DISTINCT campaign_id, ';' ORDER BY campaign_id) AS campaign_ids,
                   string_agg(DISTINCT campaign_id || '=' || campaign_key, ';'
                              ORDER BY campaign_id || '=' || campaign_key) AS campaign_keys
            FROM x GROUP BY addr, CASE WHEN addr = '' THEN from_addr END ORDER BY records DESC, from_address""",
    }


# The files the account configuration pack writes (config.report.restricted_files).
ACCOUNT_FILES = ("account_people.csv", "account_secrets.csv", "account_senders.csv")


def restricted_notice(names, listed: str = "README.txt in the folder lists what each file holds") -> str:
    """What the files of a restricted folder hold, for the terminal warning and README.txt (``listed``: where each
    file is described). It names the kinds of personal data the folder's files hold: recipient addresses (the
    recipient files, and the Email Logs pack's search recipients), and the account's users and sender identities,
    which come with account secrets, when the account configuration pack wrote its files."""
    names = [n for n in names if n != "README.txt"]
    kinds = []
    if any(n not in ACCOUNT_FILES for n in names) or not names:
        kinds.append("recipient e-mail addresses")
    account = any(n in ACCOUNT_FILES for n in names)
    if account:
        kinds.append("the account's users and sender identities from configuration snapshots")
    return ("these files hold personal data of third parties (" + ", and ".join(kinds) + ")"
            + (" and may hold account secrets" if account else "") + f"; {listed}.")


def _status(name: str, avail: dict) -> str:
    """What a file cannot show because a column is missing ('' when nothing)."""
    ev = avail["event"]
    if name in NEEDS_EVENT:
        if ev["state"] == "none":
            return (f" NOT EVALUABLE: no export has an event column, so {NEEDS_EVENT[name]} cannot be told apart from "
                    f"other records; the file holds its header only")
        if ev["state"] == "some":
            return (f" LOWER BOUND: evidence {', '.join(map(str, ev['missing_in']))} has no event column, so its "
                    f"records are not included")
    if name == "repeat_recipients.csv" and avail["message_id"]["state"] != "all" and ev["state"] != "all":
        return (" Records from exports with neither a message_id nor an event column are each counted as a "
                "message, so 'messages' can be too high for them (records_without_message_id and "
                "records_without_event show which)")
    return ""


CSV_BATCH = 10_000
_QUOTED = re.compile('[,"\n\r#]')


def csv_cell(v) -> str:
    """One value as a field of the restricted CSV files (the module docstring gives the format)."""
    if v is None:
        return ""
    t = type(v)
    if t is str:
        if v == "" or _QUOTED.search(v):
            return '"' + v.replace('"', '""') + '"'
        return v
    if t is bool:
        return "true" if v else "false"
    if t is int:
        return str(v)
    raise TypeError(f"no CSV form for a value of type {t.__name__}")


def write_query_csv(case: Case, con, path: Path, sql: str) -> Path:
    """Write the rows of ``sql`` on ``con`` to ``path`` (a new file, checked with Case.guard_output), with a header
    line of the column names. A file left by a failure is removed."""
    path = case.guard_output(path)
    cur = con.execute(sql)
    cols = [d[0] for d in cur.description]
    cell = csv_cell
    with open(path, "x", encoding="utf-8", newline="") as f:
        try:
            f.write(",".join(map(cell, cols)) + "\n")
            while True:
                rows = cur.fetchmany(CSV_BATCH)
                if not rows:
                    break
                f.write("".join(",".join(map(cell, r)) + "\n" for r in rows))
        except BaseException:
            f.close()
            os.remove(path)
            raise
    return path


def export(case: Case, con, avail: dict, stamp: str) -> list[Path]:
    """Write the restricted files. Requires analyze.prepare() and, when the case has activity records,
    targeting.build() on ``con``. The packs (sources.PACKS) with evidence in the case add their own files
    (``restricted_files``)."""
    from valkyrie_ir.sendgrid import analyze, sources
    from valkyrie_ir.sendgrid.enrich import new_dir, real_dir

    events = bool(analyze._event_entries(case))
    packs = [p for p in sources.packs() if getattr(p, "restricted_files", None) is not None
             and any(e.get("role") == "parsed" and e.get("source_type") in p.SOURCE_TYPES for e in case.evidence)]
    if (not events or avail["email"]["state"] == "none") and not packs:
        raise CaseError("the exports have no recipient (email) column, so there are no addresses to export")
    rcpt = events and avail["email"]["state"] != "none"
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
        queries = _queries(avail["event"]["state"] != "none", avail["message_id"]["state"] != "none") if rcpt else {}
        for name, sql in queries.items():
            path = case.guard_output(out_dir / name)
            written.append(path)
            write_query_csv(case, con, path, sql)
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        extra: list[tuple[Path, str]] = []
        for p in packs:
            for path, what in p.restricted_files(case, con, out_dir):
                written.append(path)
                extra.append((path, what))
                os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        if not written:
            raise CaseError("the evidence holds no recipient addresses or account personal data to export")
        readme = case.guard_output(out_dir / "README.txt")
        written.append(readme)
        with open(readme, "x", encoding="utf-8") as f:
            f.write("RESTRICTED: " + restricted_notice([p.name for p in written],
                                                       "each file is listed below with what it holds") + "\n"
                    "Keep them inside the case, share them only with people who need them (for example for "
                    "breach notification), and delete copies when they are no longer needed. To delete this "
                    "folder and record the deletion in the audit log, run "
                    "'valkyrie-ir sendgrid recipients CASE --delete FOLDER'.\n\n")
            for name, what in FILES.items():
                if name in queries:
                    f.write(f"{name}: {what}.{_status(name, avail)}\n")
            for path, what in extra:
                f.write(f"{path.name}: {what}.\n")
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
