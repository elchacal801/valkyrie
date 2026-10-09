"""Who was targeted: recipient domains, organisations, countries, mail hosting, campaigns, languages and trends.

Everything here is offline. Domain types, countries and mail hosting come from the dated tables in
``valkyrie_ir.knowledge`` and from values in the exports (the MX host SendGrid recorded for a delivery); there are no
DNS or web lookups. Campaigns and languages are heuristic groupings, labelled as such wherever they are shown.
Recipient addresses stay in the store: tables built here carry them only so that counts can be exact, and nothing
returned by ``analyze`` contains one. ``recipients.py`` is the only module that writes addresses out.
"""

from valkyrie_ir import knowledge
from valkyrie_ir.knowledge import lang
from valkyrie_ir.sendgrid import enrich
from valkyrie_ir.sendgrid.analyze import REQUEST_KEY, WITHHELD, _fix_times, _inventory, _iso, _rows

# Second-level labels under a country-code TLD that registries use as public suffixes (co.uk, com.au, gov.br ...).
# Used to find the organisation domain without the Public Suffix List; heuristic.
SLD = ("com|net|org|co|ac|gov|edu|gob|gouv|go|or|ne|mil|nic|ltd|plc|sch|nhs|police|govt|info|biz|int|web|nom|"
       "gen|firm|ind|res|ed|lg|ad|tm|me|gv|mod|asn|coop|in|gr|lt|k12")
# Organisation labels and first names too common as words to replace in subjects.
COMMON_WORDS = ("mail", "email", "info", "online", "home", "web", "net", "group", "global", "service", "services",
                "support", "news", "shop", "store", "team", "office", "admin", "sales", "contact", "hello", "help",
                "billing", "account", "accounts", "noreply", "no-reply", "test", "user", "the", "and", "you", "your",
                "for", "new", "now", "pay", "bank", "cloud", "tech", "hr", "it", "finance", "secure", "update",
                "us", "me", "go", "my", "to", "do", "on", "in", "at", "of", "or", "an", "is", "be", "no", "so", "up",
                "we", "de", "la", "le", "el", "da", "di", "du", "en", "et", "il", "un", "der", "die", "das", "les")
MAILBOX_TYPES = ("consumer mailbox", "ISP mailbox")
NO_SENDER = "(no sender)"
NO_SUBJECT = "(no subject)"


def _lit(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _country_name(code: str) -> str:
    return knowledge.COUNTRY_BY_CCTLD.get("uk" if code == "GB" else code.lower(), code)


def load_knowledge(con) -> None:
    cons = sorted(knowledge.CONSUMER_DOMAINS.items())
    con.execute("""CREATE OR REPLACE TEMP TABLE kn_consumer AS
                   SELECT unnest($1::VARCHAR[]) AS domain, unnest($2::VARCHAR[]) AS provider,
                          unnest($3::VARCHAR[]) AS kind, unnest($4::VARCHAR[]) AS country""",
                [[d for d, _ in cons], [v[0] for _, v in cons], [v[1] for _, v in cons],
                 [_country_name(v[2]) if v[2] else None for _, v in cons]])
    tl = sorted(knowledge.COUNTRY_BY_CCTLD.items())
    con.execute("""CREATE OR REPLACE TEMP TABLE kn_cctld AS
                   SELECT unnest($1::VARCHAR[]) AS tld, unnest($2::VARCHAR[]) AS country,
                          unnest($3::BOOLEAN[]) AS generic_use""",
                [[t for t, _ in tl], [c for _, c in tl], [t in knowledge.GENERIC_USE_CCTLDS for t, _ in tl]])
    con.execute("""CREATE OR REPLACE TEMP TABLE kn_suffix AS
                   SELECT unnest($1::VARCHAR[]) AS pattern, unnest($2::VARCHAR[]) AS type,
                          unnest($3::VARCHAR[]) AS note, unnest($4::INTEGER[]) AS ord""",
                [[p for p, _, _ in knowledge.SUFFIX_TYPES], [t for _, t, _ in knowledge.SUFFIX_TYPES],
                 [n for _, _, n in knowledge.SUFFIX_TYPES], list(range(len(knowledge.SUFFIX_TYPES)))])
    con.execute("""CREATE OR REPLACE TEMP TABLE kn_mx AS
                   SELECT unnest($1::VARCHAR[]) AS pattern, unnest($2::VARCHAR[]) AS provider,
                          unnest($3::INTEGER[]) AS ord""",
                [[p for p, _ in knowledge.MX_PROVIDERS], [n for _, n in knowledge.MX_PROVIDERS],
                 list(range(len(knowledge.MX_PROVIDERS)))])


def _ev(avail: dict) -> bool:
    return avail["event"]["state"] != "none"


def build(con, avail: dict) -> None:
    """Create vk_dom (one row per recipient domain), vk_unit (one row per message), vk_campaign and vk_cev (every
    analysed record with its campaign). Requires analyze.prepare() to have run on ``con``."""
    load_knowledge(con)
    stop = ", ".join(_lit(w) for w in COMMON_WORDS)
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_dom AS
        WITH d AS (
            SELECT email_domain AS domain, rtrim(email_domain, '.') AS dn,
                   count(DISTINCT email) AS recipients,
                   count(DISTINCT email) FILTER (WHERE event = 'processed') AS recipients_processed,
                   count(*) FILTER (WHERE event = 'processed') AS processed,
                   count(*) FILTER (WHERE event = 'delivered') AS delivered,
                   count(*) FILTER (WHERE event IN ('bounce', 'blocked')) AS bounced_or_blocked,
                   count(*) FILTER (WHERE event = 'dropped') AS dropped,
                   count(*) FILTER (WHERE event = 'deferred') AS deferred,
                   count(DISTINCT email) FILTER (WHERE event = 'open') AS openers,
                   count(DISTINCT email) FILTER (WHERE event = 'click') AS clickers,
                   count(*) FILTER (WHERE event = 'spamreport') AS spam_reports,
                   min(ts_utc) FILTER (WHERE event = 'processed') AS first_processed_utc
            FROM sg_ev WHERE email_domain IS NOT NULL GROUP BY 1),
        mxc AS (
            SELECT email_domain AS domain, lower(rtrim(trim(mx), '.')) AS mx_host, count(*) AS n
            FROM sg_ev WHERE email_domain IS NOT NULL AND mx <> '' GROUP BY 1, 2),
        mx AS (SELECT domain, mx_host, count(*) OVER (PARTITION BY domain) AS mx_hosts
               FROM mxc QUALIFY row_number() OVER (PARTITION BY domain ORDER BY n DESC, mx_host) = 1),
        mxp AS (SELECT h.mx_host, arg_min(k.provider, k.ord) AS provider
                FROM (SELECT DISTINCT mx_host FROM mx) h JOIN kn_mx k ON regexp_matches(h.mx_host, k.pattern)
                GROUP BY 1),
        o AS (
            SELECT d.*, regexp_extract(dn, '([^.]+)$', 1) AS tld,
                   regexp_matches(dn, '\\.({SLD})\\.[a-z]{{2}}$') AS has_sld,
                   CASE WHEN regexp_matches(dn, '\\.({SLD})\\.[a-z]{{2}}$')
                        THEN coalesce(nullif(regexp_extract(dn, '([^.]+\\.[^.]+\\.[^.]+)$', 1), ''), dn)
                        ELSE coalesce(nullif(regexp_extract(dn, '([^.]+\\.[^.]+)$', 1), ''), dn) END AS org_domain
            FROM d),
        sfx AS (SELECT o.dn, arg_min(k.type, k.ord) AS type, arg_min(k.note, k.ord) AS note
                FROM (SELECT DISTINCT dn FROM o) o JOIN kn_suffix k ON regexp_matches(o.dn, k.pattern) GROUP BY 1)
        SELECT o.*, split_part(o.org_domain, '.', 1) AS org_label,
               c.provider AS mailbox_provider,
               CASE c.kind WHEN 'consumer' THEN 'consumer mailbox' WHEN 'isp' THEN 'ISP mailbox'
                    ELSE coalesce(sfx.type, 'organisation or other') END AS domain_type,
               sfx.note AS suffix_note,
               CASE WHEN c.country IS NOT NULL THEN c.country
                    WHEN c.provider IS NOT NULL THEN NULL
                    WHEN t.tld IS NOT NULL AND (NOT t.generic_use OR o.has_sld) THEN t.country
                    WHEN o.tld IN ('gov', 'mil') THEN 'United States' END AS country,
               CASE WHEN c.country IS NOT NULL THEN 'mailbox provider''s country'
                    WHEN c.provider IS NOT NULL THEN 'international mailbox provider'
                    WHEN t.tld IS NOT NULL AND (NOT t.generic_use OR o.has_sld) THEN 'country-code TLD'
                    WHEN t.tld IS NOT NULL THEN 'country-code TLD widely used generically'
                    WHEN o.tld IN ('gov', 'mil') THEN 'US-restricted TLD'
                    ELSE 'generic TLD' END AS country_basis,
               mx.mx_host, mx.mx_hosts,
               CASE WHEN mx.mx_host IS NULL THEN NULL ELSE coalesce(mxp.provider, 'other (not in the table)') END
                   AS mail_host,
               c.provider IS NOT NULL AS is_mailbox
        FROM o LEFT JOIN kn_consumer c ON c.domain = o.dn
               LEFT JOIN kn_cctld t ON t.tld = o.tld
               LEFT JOIN sfx ON sfx.dn = o.dn
               LEFT JOIN mx ON mx.domain = o.domain
               LEFT JOIN mxp ON mxp.mx_host = mx.mx_host""")

    # One unit per message (SendGrid's message_id is per recipient); records without a message ID are their own
    # unit. The unit's subject and sender come from its 'processed' record when there is one.
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_unit AS
        WITH p AS (
            SELECT message_id AS unit, subject, from_addr, email, email_domain, ts_utc, evidence_id, ordinal
            FROM sg_ev WHERE message_id <> '' AND (subject <> '' OR from_addr <> '')
            QUALIFY row_number() OVER (PARTITION BY message_id
                                       ORDER BY (event = 'processed') DESC NULLS LAST, ts_utc NULLS LAST,
                                                evidence_id, ordinal) = 1
            UNION ALL
            SELECT 'row:' || evidence_id || ':' || ordinal, subject, from_addr, email, email_domain, ts_utc,
                   evidence_id, ordinal
            FROM sg_ev WHERE coalesce(message_id, '') = '' AND (subject <> '' OR from_addr <> '')),
        a AS (
            SELECT p.unit, p.email_domain, coalesce(p.subject, '') AS subject, coalesce(p.from_addr, '') AS from_addr,
                   coalesce(fm.addr, '') AS addr, coalesce(fm.sender, '') AS fsender,
                   coalesce(p.email, '') AS email, coalesce(vk_addr(p.email), '') AS email_addr,
                   split_part(coalesce(p.email, ''), '@', 1) AS lp,
                   regexp_extract(split_part(coalesce(p.email, ''), '@', 1), '^([a-z]+)', 1) AS fname,
                   d.org_label, split_part(d.dn, '.', 1) AS host_label,
                   CASE WHEN strpos(d.org_label, '-') > 0 THEN split_part(d.org_label, '-', 1) END AS org_prefix,
                   lower(vk_redact(coalesce(p.subject, ''))) AS s0
            FROM p LEFT JOIN vk_dom d ON d.domain = p.email_domain
                   LEFT JOIN vk_from_map fm ON fm.from_addr = p.from_addr),
        b AS (
            SELECT a.*,
                   CASE WHEN length(coalesce(email_domain, '')) >= 4 THEN replace(s0, email_domain, '<rcpt-domain>')
                        ELSE s0 END AS s1
            FROM a),
        c AS (
            SELECT b.*,
                   CASE WHEN length(org_label) >= 2 AND org_label NOT IN ({stop})
                             AND regexp_full_match(org_label, '[a-z0-9-]+')
                        THEN regexp_replace(s1, '\\b' || org_label || '\\b', '<rcpt-org>', 'g') ELSE s1 END AS s1b
            FROM b),
        c1 AS (
            SELECT c.*,
                   CASE WHEN host_label <> org_label AND length(host_label) >= 2 AND host_label NOT IN ({stop})
                             AND regexp_full_match(host_label, '[a-z0-9-]+')
                        THEN regexp_replace(s1b, '\\b' || host_label || '\\b', '<rcpt-org>', 'g') ELSE s1b END AS s1c
            FROM c),
        c2 AS (
            SELECT c1.*,
                   CASE WHEN length(org_prefix) >= 4 AND org_prefix NOT IN ({stop})
                             AND regexp_full_match(org_prefix, '[a-z0-9]+')
                        THEN regexp_replace(s1c, '\\b' || org_prefix || '\\b', '<rcpt-org>', 'g') ELSE s1c END AS s2
            FROM c1),
        e AS (
            SELECT c2.*,
                   CASE WHEN length(lp) >= 4 THEN replace(s2, lp, '<rcpt-mailbox>') ELSE s2 END AS s3
            FROM c2),
        f AS (
            SELECT e.*,
                   CASE WHEN length(fname) >= 3 AND fname NOT IN ({stop})
                        THEN regexp_replace(s3, '\\b' || fname || '\\b', '<rcpt-name>', 'g') ELSE s3 END AS s4
            FROM e)
        SELECT unit,
               CASE WHEN trim(from_addr) = '' THEN {_lit(NO_SENDER)}
                    WHEN addr <> '' AND (addr = email OR addr = email_addr) THEN {_lit(WITHHELD)}
                    WHEN addr <> '' AND email_domain IS NOT NULL AND ends_with(addr, '@' || email_domain) THEN
                         split_part(addr, '@', 1) || '@<rcpt-domain>'
                    WHEN addr <> '' THEN addr
                    ELSE fsender END AS sender,
               CASE WHEN trim(subject) = '' THEN {_lit(NO_SUBJECT)}
                    ELSE regexp_replace(trim(regexp_replace(regexp_replace(s4, '[a-z0-9]*[0-9][a-z0-9]*', '#', 'g'),
                                                            '#([-./:,_ ]*#)+', '#', 'g')), '\\s+', ' ', 'g')
                    END AS template,
               vk_redact(subject) AS subject_shown,
               strpos(s0, '<email>') > 0 AS p_email,
               s1 <> s0 AS p_domain, s2 <> s1 AS p_org, s3 <> s2 AS p_mailbox, s4 <> s3 AS p_name,
               addr <> '' AND email_domain IS NOT NULL AND ends_with(addr, '@' || email_domain)
                   AND addr <> email AND addr <> email_addr AS sender_in_rcpt_domain,
               addr <> '' AND (addr = email OR addr = email_addr) AS sender_is_rcpt
        FROM f""")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_cev0 AS
        SELECT e.evidence_id, e.ordinal, e.record_id, e.ts_utc, e.event, e.message_id, e.msg_root,
               e.recv_message_id, e.email, e.email_domain, e.originating_ip, e.url_domain, e.template_id, e.category,
               coalesce(u.sender, '(no sender or subject)') AS sender,
               coalesce(u.template, '(no sender or subject)') AS template
        FROM sg_ev e LEFT JOIN vk_unit u
             ON u.unit = CASE WHEN coalesce(e.message_id, '') <> '' THEN e.message_id
                              ELSE 'row:' || e.evidence_id || ':' || e.ordinal END""")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_campaign_key AS
        SELECT sender, template,
               row_number() OVER (ORDER BY first_processed NULLS LAST, first_any NULLS LAST, sender, template) AS cid,
               sha256(sender || chr(10) || template) AS template_key
        FROM (SELECT sender, template, min(ts_utc) FILTER (WHERE event = 'processed') AS first_processed,
                     min(ts_utc) AS first_any
              FROM vk_cev0 GROUP BY 1, 2)""")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_cev AS
        SELECT c.*, k.cid, printf('C%04d', k.cid) AS campaign_id, k.template_key
        FROM vk_cev0 c JOIN vk_campaign_key k USING (sender, template)""")
    con.execute("DROP TABLE vk_cev0")
    n_ev, n_cev = con.execute("SELECT (SELECT count(*) FROM sg_ev), (SELECT count(*) FROM vk_cev)").fetchone()
    if n_ev != n_cev:
        raise RuntimeError(f"internal check failed: {n_ev:,} analysed records but {n_cev:,} assigned to campaigns")


def _campaigns(con, ev: bool, top: int) -> dict:
    P = "count(*) FILTER (WHERE event = 'processed')" if ev else "NULL"

    def f(cond: str, distinct_email: bool = False) -> str:
        if not ev:
            return "NULL"
        return (f"count(DISTINCT email) FILTER (WHERE email <> '' AND {cond})" if distinct_email
                else f"count(*) FILTER (WHERE {cond})")
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_campaign AS
        WITH c AS (
            SELECT cid, campaign_id, sender, template, any_value(template_key) AS template_key, {P} AS processed,
                   count(*) AS records,
                   count(DISTINCT email) FILTER (WHERE email <> '') AS recipients,
                   count(DISTINCT email_domain) AS recipient_domains,
                   count(DISTINCT {REQUEST_KEY}) FILTER (WHERE {REQUEST_KEY} <> '') AS request_keys,
                   count(DISTINCT originating_ip) FILTER (WHERE originating_ip <> '') AS originating_ips,
                   {f("event = 'delivered'")} AS delivered,
                   {f("event IN ('bounce', 'blocked')")} AS bounced_or_blocked,
                   {f("event = 'dropped'")} AS dropped,
                   {f("event = 'deferred'")} AS deferred,
                   {f("event = 'open'", True)} AS openers,
                   {f("event = 'click'", True)} AS clickers,
                   {f("event = 'click'")} AS clicks,
                   {f("event = 'spamreport'")} AS spam_reports,
                   {f("event IN ('unsubscribe', 'group_unsubscribe')")} AS unsubscribes,
                   {f("event IN ('bounce', 'blocked', 'dropped')", True)} AS recipients_failed,
                   count(DISTINCT url_domain) AS link_domains,
                   count(DISTINCT template_id) FILTER (WHERE template_id <> '') AS template_ids,
                   min(ts_utc) FILTER (WHERE event = 'processed') AS first_processed_utc,
                   max(ts_utc) FILTER (WHERE event = 'processed') AS last_processed_utc,
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM vk_cev GROUP BY cid, campaign_id, sender, template),
        ip AS (SELECT cid, originating_ip FROM (SELECT cid, originating_ip, count(*) n FROM vk_cev
                                               WHERE originating_ip <> '' GROUP BY 1, 2)
               QUALIFY row_number() OVER (PARTITION BY cid ORDER BY n DESC, originating_ip) = 1),
        ex AS (SELECT k.cid, u.subject_shown, count(*) AS n FROM vk_unit u JOIN vk_campaign_key k USING (sender, template)
               GROUP BY 1, 2),
        ex1 AS (SELECT cid, subject_shown FROM ex
                QUALIFY row_number() OVER (PARTITION BY cid ORDER BY n DESC, subject_shown) = 1),
        nv AS (SELECT cid, count(*) AS subject_variants FROM ex GROUP BY 1),
        pz AS (SELECT k.cid, count(*) AS units,
                      count(*) FILTER (WHERE p_email OR p_domain OR p_org OR p_mailbox OR p_name) AS personalised,
                      count(*) FILTER (WHERE sender_in_rcpt_domain) AS sender_in_rcpt_domain
               FROM vk_unit u JOIN vk_campaign_key k USING (sender, template) GROUP BY 1)
        SELECT c.*, ip.originating_ip AS top_originating_ip, ex1.subject_shown AS example_subject,
               coalesce(nv.subject_variants, 0) AS subject_variants, coalesce(pz.units, 0) AS units,
               coalesce(pz.personalised, 0) AS personalised_units,
               coalesce(pz.sender_in_rcpt_domain, 0) AS sender_in_rcpt_domain_units,
               CASE WHEN c.first_processed_utc IS NOT NULL AND c.last_processed_utc > c.first_processed_utc
                    THEN round(c.processed / (epoch(c.last_processed_utc) - epoch(c.first_processed_utc)) * 60, 1)
                    END AS processed_per_minute
        FROM c LEFT JOIN ip USING (cid) LEFT JOIN ex1 USING (cid) LEFT JOIN nv USING (cid) LEFT JOIN pz USING (cid)""")
    # Language and script per campaign, from its most common (redacted) subject.
    rows = con.execute("SELECT cid, coalesce(example_subject, '') FROM vk_campaign ORDER BY cid").fetchall()
    cids, codes, confs, bases, scripts = [], [], [], [], []
    for cid, subj in rows:
        code, conf, basis = lang.guess(subj) if subj else ("und", "low", "no subject")
        cids.append(cid)
        codes.append(code)
        confs.append(conf)
        bases.append(basis)
        scripts.append(lang.main_script(subj))
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_clang AS
                   SELECT unnest($1::BIGINT[]) AS cid, unnest($2::VARCHAR[]) AS lang,
                          unnest($3::VARCHAR[]) AS lang_confidence, unnest($4::VARCHAR[]) AS lang_basis,
                          unnest($5::VARCHAR[]) AS script""", [cids, codes, confs, bases, scripts])
    names = sorted(lang.LANG_NAMES.items())
    con.execute("""CREATE OR REPLACE TEMP TABLE kn_lang AS
                   SELECT unnest($1::VARCHAR[]) AS lang, unnest($2::VARCHAR[]) AS language""",
                [[k for k, _ in names], [v for _, v in names]])
    sql = """
        SELECT c.campaign_id, c.sender, c.template, c.example_subject, c.subject_variants,
               l.lang, n.language, l.lang_confidence, l.lang_basis, l.script, c.processed, c.records, c.recipients,
               c.recipient_domains, c.request_keys, c.originating_ips, c.top_originating_ip, c.delivered,
               c.bounced_or_blocked, c.dropped, c.deferred, c.recipients_failed, c.openers, c.clickers, c.clicks,
               c.spam_reports, c.unsubscribes, c.link_domains, c.template_ids, c.units, c.personalised_units,
               c.sender_in_rcpt_domain_units, c.processed_per_minute, c.first_processed_utc, c.last_processed_utc,
               c.first_utc, c.last_utc, c.template_key
        FROM vk_campaign c JOIN vk_clang l USING (cid) LEFT JOIN kn_lang n USING (lang)
        ORDER BY c.cid"""
    by_volume = sql.replace("ORDER BY c.cid", "ORDER BY c.processed DESC NULLS LAST, c.records DESC, c.cid")
    inv = _inventory(con, by_volume, top, times=("first_processed_utc", "last_processed_utc", "first_utc",
                                                  "last_utc"))
    inv["sql"] = sql
    return inv


def analyze(con, avail: dict, top: int) -> dict:
    """The targeting tables. Call build() first."""
    ev = _ev(avail)
    has_email = avail["email"]["state"] != "none"
    has_content = avail["subject"]["state"] != "none" or avail["from_addr"]["state"] != "none"
    has_mx = avail["mx"]["state"] != "none"
    P = "sum(processed)" if ev else "NULL"

    def s(col: str) -> str:
        return f"sum({col})" if ev else "NULL"
    out: dict = {"evaluable": {"recipients": has_email, "campaigns": has_content, "events": ev, "mx": has_mx},
                 "knowledge_compiled": knowledge.COMPILED}
    out["domain_types"] = _rows(con, f"""
        SELECT domain_type, count(*) AS domains, sum(recipients) AS recipients, {P} AS processed,
               {s('delivered')} AS delivered, {s('bounced_or_blocked')} AS bounced_or_blocked,
               {s('dropped')} AS dropped, {s('openers')} AS openers, {s('clickers')} AS clickers
        FROM vk_dom GROUP BY 1 ORDER BY recipients DESC, domain_type""")
    out["mailbox_providers"] = _inventory(con, f"""
        SELECT mailbox_provider AS provider, min(domain_type) AS kind, count(*) AS domains,
               sum(recipients) AS recipients, {P} AS processed, {s('delivered')} AS delivered
        FROM vk_dom WHERE mailbox_provider IS NOT NULL GROUP BY 1 ORDER BY recipients DESC, provider""", top, times=())
    out["countries"] = _inventory(con, f"""
        SELECT coalesce(country, '(unknown)') AS country, country_basis AS basis, count(*) AS domains,
               sum(recipients) AS recipients, {P} AS processed, {s('delivered')} AS delivered,
               {s('clickers')} AS clickers
        FROM vk_dom GROUP BY 1, 2 ORDER BY recipients DESC, country, basis""", top, times=())
    out["organisations"] = _inventory(con, f"""
        SELECT org_domain, arg_max(domain_type, (recipients, domain)) AS domain_type, count(*) AS domains,
               sum(recipients) AS recipients, {P} AS processed, {s('delivered')} AS delivered,
               {s('bounced_or_blocked')} AS bounced_or_blocked, {s('dropped')} AS dropped,
               {s('openers')} AS openers, {s('clickers')} AS clickers,
               arg_max(country, (recipients, domain)) AS country,
               arg_max(country_basis, (recipients, domain)) AS country_basis,
               arg_max(mail_host, (recipients, domain)) AS mail_host, min(first_processed_utc) AS first_processed_utc
        FROM vk_dom WHERE NOT is_mailbox GROUP BY 1 ORDER BY recipients DESC, org_domain""", top,
        times=("first_processed_utc",))
    out["domains_sql"] = f"""
        SELECT domain, org_domain, domain_type, suffix_note, mailbox_provider, country, country_basis, tld,
               mail_host, mx_host, mx_hosts, recipients, recipients_processed, processed, delivered,
               bounced_or_blocked, dropped, deferred, openers, clickers, spam_reports,
               strftime(first_processed_utc, '%Y-%m-%dT%H:%M:%SZ') AS first_processed_utc
        FROM vk_dom ORDER BY recipients DESC, domain"""
    out["mail_hosts"] = (_inventory(con, """
        SELECT coalesce(mail_host, '(no MX host recorded)') AS mail_host, count(*) AS domains,
               sum(recipients) AS recipients, sum(delivered) AS delivered
        FROM vk_dom GROUP BY 1 ORDER BY recipients DESC, mail_host""", top, times=()) if has_mx else None)
    out["campaigns"] = _campaigns(con, ev, top)
    out["languages"] = _rows(con, f"""
        SELECT l.lang, n.language, count(DISTINCT e.cid) AS campaigns,
               {"count(*) FILTER (WHERE e.event = 'processed')" if ev else "NULL"} AS processed,
               count(DISTINCT e.email) FILTER (WHERE e.email <> '') AS recipients,
               string_agg(DISTINCT l.lang_confidence, ', ' ORDER BY l.lang_confidence) AS confidence
        FROM vk_cev e JOIN vk_clang l USING (cid) LEFT JOIN kn_lang n USING (lang)
        GROUP BY 1, 2 ORDER BY processed DESC NULLS LAST, recipients DESC, l.lang""")
    out["scripts"] = _rows(con, f"""
        SELECT l.script, count(DISTINCT e.cid) AS campaigns,
               {"count(*) FILTER (WHERE e.event = 'processed')" if ev else "NULL"} AS processed
        FROM vk_cev e JOIN vk_clang l USING (cid) GROUP BY 1 ORDER BY processed DESC NULLS LAST, campaigns DESC,
             l.script""")
    out["locales"] = _inventory(con, f"""
        SELECT l.lang, n.language, coalesce(d.country, '(unknown)') AS country,
               count(DISTINCT e.email) FILTER (WHERE e.email <> '') AS recipients,
               {"count(*) FILTER (WHERE e.event = 'processed')" if ev else "NULL"} AS processed
        FROM vk_cev e JOIN vk_clang l USING (cid) LEFT JOIN kn_lang n USING (lang)
             LEFT JOIN vk_dom d ON d.domain = e.email_domain
        GROUP BY 1, 2, 3 ORDER BY recipients DESC, processed DESC NULLS LAST, l.lang, country""", top, times=())
    out["campaign_link_domains_sql"] = """
        SELECT campaign_id, url_domain, count(*) AS clicks, count(DISTINCT email) FILTER (WHERE email <> '')
               AS clickers, strftime(min(ts_utc), '%Y-%m-%dT%H:%M:%SZ') AS first_click_utc
        FROM vk_cev WHERE event = 'click' AND url_domain IS NOT NULL
        GROUP BY 1, 2 ORDER BY campaign_id, clicks DESC, url_domain"""
    out["campaign_hourly_sql"] = f"""
        SELECT campaign_id, strftime(date_trunc('hour', ts_utc), '%Y-%m-%dT%H:00:00Z') AS hour_utc,
               {"count(*) FILTER (WHERE event = 'processed')" if ev else "NULL"} AS processed, count(*) AS records
        FROM vk_cev WHERE ts_utc IS NOT NULL GROUP BY 1, 2 ORDER BY 1, 2"""
    out["trends"] = _trends(con, ev, has_email, top)
    out["enrichment"] = enrich.load(con, top)
    return out


def _trends(con, ev: bool, has_email: bool, top: int) -> dict:
    t: dict = {}
    tot = con.execute("SELECT coalesce(sum(recipients), 0) FROM vk_dom").fetchone()[0]
    top10 = con.execute("SELECT coalesce(sum(recipients), 0) FROM (SELECT recipients FROM vk_dom "
                        "ORDER BY recipients DESC, domain LIMIT 10)").fetchone()[0]
    mailbox = con.execute("SELECT coalesce(sum(recipients), 0) FROM vk_dom WHERE is_mailbox").fetchone()[0]
    t["concentration"] = {"recipients": tot, "top10_domains_recipients": top10, "mailbox_recipients": mailbox,
                          "organisation_recipients": tot - mailbox}
    pz = _rows(con, """
        SELECT count(*) AS units,
               count(*) FILTER (WHERE p_email) AS subject_has_address,
               count(*) FILTER (WHERE p_domain) AS subject_has_recipient_domain,
               count(*) FILTER (WHERE p_org) AS subject_has_recipient_org,
               count(*) FILTER (WHERE p_mailbox) AS subject_has_recipient_mailbox,
               count(*) FILTER (WHERE p_name) AS subject_has_recipient_name,
               count(*) FILTER (WHERE p_email OR p_domain OR p_org OR p_mailbox OR p_name) AS personalised,
               count(*) FILTER (WHERE sender_in_rcpt_domain) AS sender_in_recipient_domain,
               count(*) FILTER (WHERE sender_is_rcpt) AS sender_is_recipient
        FROM vk_unit""")[0]
    t["personalisation"] = pz
    if not (ev and has_email):
        t["list_quality"] = t["repeat_recipients"] = t["earliest_sends"] = None
        return t
    t["list_quality"] = _rows(con, """
        SELECT count(DISTINCT email) FILTER (WHERE event = 'processed') AS recipients_processed,
               count(DISTINCT email) FILTER (WHERE event = 'delivered') AS recipients_delivered,
               count(DISTINCT email) FILTER (WHERE event IN ('bounce', 'blocked')) AS recipients_bounced_or_blocked,
               count(DISTINCT email) FILTER (WHERE event = 'dropped') AS recipients_dropped,
               count(DISTINCT email) FILTER (WHERE event IN ('open', 'click')) AS recipients_engaged,
               count(DISTINCT email) FILTER (WHERE event = 'spamreport') AS recipients_reported_spam
        FROM vk_cev WHERE email <> ''""")[0]
    rr = _rows(con, """
        WITH r AS (SELECT email, count(DISTINCT message_id) FILTER (WHERE message_id <> '') AS messages,
                          count(*) AS processed, count(DISTINCT cid) AS campaigns, min(ts_utc) AS first_utc,
                          min(email_domain) AS domain
                   FROM vk_cev WHERE event = 'processed' AND email <> '' GROUP BY 1)
        SELECT count(*) FILTER (WHERE processed > 1) AS recipients_sent_more_than_once,
               max(processed) AS max_sends_to_one_recipient,
               quantile_disc(processed, 0.5) AS median_sends_per_recipient
        FROM r""")[0]
    rr["top"] = _fix_times(_rows(con, f"""
        WITH r AS (SELECT email, count(*) AS processed, count(DISTINCT cid) AS campaigns, min(ts_utc) AS first_utc,
                          min(email_domain) AS domain
                   FROM vk_cev WHERE event = 'processed' AND email <> '' GROUP BY 1)
        SELECT row_number() OVER (ORDER BY r.processed DESC, r.first_utc NULLS LAST, r.email) AS rank, r.domain,
               d.domain_type, r.processed, r.campaigns, r.first_utc
        FROM r LEFT JOIN vk_dom d ON d.domain = r.domain WHERE r.processed > 1
        ORDER BY rank LIMIT {int(top)}"""), "first_utc")
    t["repeat_recipients"] = rr
    t["earliest_sends"] = _fix_times(_rows(con, f"""
        SELECT e.ts_utc, e.email_domain AS domain, d.domain_type, e.campaign_id, e.originating_ip, e.evidence_id,
               e.ordinal, e.record_id
        FROM vk_cev e LEFT JOIN vk_dom d ON d.domain = e.email_domain
        WHERE e.event = 'processed' AND e.ts_utc IS NOT NULL
        ORDER BY e.ts_utc, e.evidence_id, e.ordinal LIMIT {int(top)}"""), "ts_utc")
    return t


def headline(tg: dict) -> list[str]:
    """Plain statements about targeting for §1-style summaries (no addresses)."""
    out = []
    c = tg["trends"]["concentration"]
    if c["recipients"]:
        out.append(f"{c['recipients']:,} recipients in {sum(r['domains'] for r in tg['domain_types']):,} domains; "
                   f"{c['mailbox_recipients'] / c['recipients']:.0%} at consumer or ISP mailbox domains, "
                   f"{c['organisation_recipients'] / c['recipients']:.0%} at organisation or other domains.")
    return out


def iso(v):
    return _iso(v)
