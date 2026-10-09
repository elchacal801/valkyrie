"""Who was targeted: recipient domains, organisations, countries, mail hosting, campaigns, languages and trends.

Everything here is offline. Domain types, countries and mail hosting come from the dated tables in
``valkyrie_ir.knowledge`` and from values in the exports (the MX host SendGrid recorded for a delivery); there are no
DNS or web lookups. Campaigns and languages are heuristic groupings, labelled as such wherever they are shown.
Recipient addresses stay in the store: tables built here carry them only so that counts can be exact, and nothing
returned by ``analyze`` contains one. A From address that is also a recipient address in the case is shown as
``<recipient address>@domain``, and a From local part that is a recipient's mailbox name as ``<rcpt-mailbox>``;
``recipients.py`` is the only module that writes addresses out.

Event-based counts (processed, delivered, opened ...) are NULL when no export has an event column. When only some
exports have one, every table also carries ``records_without_event``: a row whose records all come from exports
without the column has NULL counts, and a row with some such records has counts that are lower bounds.
"""

import json
import re

from valkyrie_ir import knowledge
from valkyrie_ir.knowledge import lang
from valkyrie_ir.sendgrid import enrich
from valkyrie_ir.sendgrid.analyze import (MASK_AFTER, MASK_BEFORE, MBOX, RCPT_MASK, REQUEST_KEY, WITHHELD, _inventory,
                                          _iso, _na, _rows, rep_macro)
from valkyrie_ir.sendgrid.recipients import EARLIEST

MAILBOX_TYPES = ("consumer mailbox", "ISP mailbox")
NO_SENDER = "(no sender)"
NO_SUBJECT = "(no subject)"
OWN_DOMAIN = "<rcpt-org-domain>"   # a From domain equal to each recipient's own organisation domain
SEVERAL_DOMAINS = "<several domains>"   # From addresses that are recipient addresses, at more than one domain
VARIOUS = "<various From addresses>"     # a template sent from many one-off From addresses (spoofed or rotated)
ONE_OFF_UNITS = 2     # a From address used for at most this many messages with one template is a one-off sender
ONE_OFF_MIN = 3       # one-off From addresses a template needs before they are grouped as one campaign
CAMPAIGN_KEY_LENGTHS = (12, 16)   # hex digits of a campaign key; a key that collides at one length takes the next
_PLACEHOLDER = re.compile(r"<(?:rcpt-[a-z-]+|email|recipient address)>")
# Letters a name may carry accents on, and the accented forms matched for each (vk_npat, used when folding a text
# changes its length).
NAME_FOLD = "translate(strip_accents(lower({t})), 'łøđıħŧŀĸ', 'lodihtlk')"
NAME_LETTERS = {"a": "aàáâãäåāăą", "c": "cçćĉċč", "d": "dďđ", "e": "eèéêëēĕėęě", "g": "gĝğġģ", "h": "hĥħ",
                "i": "iìíîïĩīĭįı", "j": "jĵ", "k": "kķ", "l": "lĺļľŀł", "n": "nñńņňŉ", "o": "oòóôõöøōŏő",
                "r": "rŕŗř", "s": "sśŝşšș", "t": "tţťŧț", "u": "uùúûüũūŭůűų", "w": "wŵ", "y": "yýÿŷ", "z": "zźżž"}


def _lit(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _country_name(code: str) -> str:
    return knowledge.COUNTRY_BY_CCTLD.get("uk" if code == "GB" else code.lower(), code)


def _json(values) -> str:
    return json.dumps(list(values), ensure_ascii=True)


def _load(con, name: str, cols: list[tuple[str, str, list]]) -> None:
    """A temp table from Python columns, bound as one JSON parameter per column (binding lists is slow)."""
    sel = ", ".join(f"unnest(from_json(?, '[\"{typ}\"]')) AS {col}" for col, typ, _ in cols)
    con.execute(f"CREATE OR REPLACE TEMP TABLE {name} AS SELECT {sel}", [_json(v) for _, _, v in cols])


def load_knowledge(con) -> None:
    cons = sorted(knowledge.CONSUMER_DOMAINS.items())
    _load(con, "kn_consumer", [("domain", "VARCHAR", [d for d, _ in cons]),
                               ("provider", "VARCHAR", [v[0] for _, v in cons]),
                               ("kind", "VARCHAR", [v[1] for _, v in cons]),
                               ("country", "VARCHAR", [_country_name(v[2]) if v[2] else None for _, v in cons])])
    tl = sorted(knowledge.COUNTRY_BY_CCTLD.items())
    idn = sorted(knowledge.IDN_CCTLDS.items()) + sorted(knowledge.IDN_CCTLD_ASCII.items())
    _load(con, "kn_cctld", [("tld", "VARCHAR", [t for t, _ in tl] + [t for t, _ in idn]),
                            ("country", "VARCHAR", [c for _, c in tl] + [c for _, c in idn]),
                            ("generic_use", "BOOLEAN", [t in knowledge.GENERIC_USE_CCTLDS for t, _ in tl]
                             + [False] * len(idn))])


def _first_match(patterns: list, value: str):
    for i, p in enumerate(patterns):
        if p.search(value):
            return i
    return None


def _load_orgmap(con) -> None:
    """vk_orgmap: the registrable (organisation) domain and the registry-suffix type of every recipient and sender
    domain, and vk_mxmap: the provider of every recorded MX host. Computed once per distinct value in Python (a
    regular expression taken from a table column would be compiled again for every row in SQL)."""
    doms = [r[0] for r in con.execute("""
        SELECT DISTINCT dn FROM (
            SELECT rtrim(email_domain, '.') AS dn FROM sg_ev WHERE email_domain IS NOT NULL
            UNION ALL
            SELECT rtrim(regexp_extract(addr, '@([^@]*)$', 1), '.') FROM vk_from_map WHERE contains(addr, '@'))
        WHERE dn <> '' ORDER BY 1""").fetchall()]
    orgs = [knowledge.registrable_domain(d) for d in doms]
    sfx = [re.compile(p) for p, _, _ in knowledge.SUFFIX_TYPES]
    hit = [_first_match(sfx, d) for d in doms]
    types = [None if i is None else knowledge.SUFFIX_TYPES[i] for i in hit]
    _load(con, "vk_orgmap", [("dn", "VARCHAR", doms), ("org_domain", "VARCHAR", [o for o, _ in orgs]),
                             ("has_sld", "BOOLEAN", [s for _, s in orgs]),
                             ("sfx_type", "VARCHAR", [t and t[1] for t in types]),
                             ("sfx_note", "VARCHAR", [t and t[2] for t in types])])
    hosts = [r[0] for r in con.execute("SELECT DISTINCT lower(rtrim(trim(mx), '.')) AS h FROM sg_ev WHERE mx <> '' "
                                       "ORDER BY 1").fetchall()]
    mxp = [re.compile(p) for p, _ in knowledge.MX_PROVIDERS]
    found = [_first_match(mxp, h) for h in hosts]
    _load(con, "vk_mxmap", [("mx_host", "VARCHAR", [h for h, i in zip(hosts, found) if i is not None]),
                            ("provider", "VARCHAR", [knowledge.MX_PROVIDERS[i][1] for i in found if i is not None])])


def _ev(avail: dict) -> bool:
    return avail["event"]["state"] != "none"


def _macros(con) -> None:
    # Subject template: Unicode digits read as ASCII, numbers (and words containing digits) become '#', runs of '#'
    # joined by separators collapse, white space is normalised.
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_tnorm(s) AS
                   regexp_replace(trim(regexp_replace(regexp_replace(regexp_replace(s, '\\p{Nd}', '0', 'g'),
                                                                     '[a-z0-9]*[0-9][a-z0-9]*', '#', 'g'),
                                                      '#([-./:,_ ]*#)+', '#', 'g')), '\\s+', ' ', 'g')""")
    # Sender local part for grouping: digit runs and words containing digits, hex-like words (8+ letters a-f) and
    # very long words (20+ letters) become '#'.
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_lpnorm1(s) AS
                   regexp_replace(s, '(^|[._+\\-])([a-f]{8,}|[a-z]{20,})($|[._+\\-])', '\\1#\\3', 'g')""")
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_lpnorm(s) AS
                   regexp_replace(vk_lpnorm1(vk_lpnorm1(regexp_replace(regexp_replace(s, '\\p{Nd}', '0', 'g'),
                                                                       '[a-z0-9]*[0-9][a-z0-9]*', '#', 'g'))),
                                  '#([._+\\-]*#)+', '#', 'g')""")
    # Replace a recipient-specific literal in a subject (case-insensitive): as a whole word (organisation names), or
    # wherever the characters around it are not ASCII letters or digits (domains and mailbox names, see
    # analyze.MASK_BEFORE). NULL literal: unchanged.
    con.execute(rep_macro("vk_ph_word", "lower({t})", "[a-z0-9_]", "'(?i)(^|\\W)' || regexp_escape(lit) || '($|\\W)'"))
    con.execute("CREATE OR REPLACE TEMP MACRO vk_ph_tok(s, lit, ph) AS vk_mask_tok(s, lit, ph)")
    # Names are compared folded: lower case, without accents, with letters that have no accent to strip read as their
    # base letter ('jose' matches José, 'lukasz' Łukasz).
    con.execute(f"CREATE OR REPLACE TEMP MACRO vk_fold(x) AS {NAME_FOLD.format(t='x')}")
    folded = "strip_accents(lower(x))"
    for base, cls in NAME_LETTERS.items():
        folded = f"replace({folded}, '{base}', '[{cls}]')"
    con.execute(f"CREATE OR REPLACE TEMP MACRO vk_npat(x) AS {folded}")
    # One folded name, replaced wherever the characters around it are not Latin letters or digits ('Kenji様' holds the
    # name Kenji); names: several, joined by '|' (NULL: unchanged).
    con.execute(rep_macro("vk_rep_name", NAME_FOLD, "[\\p{Latin}\\p{N}]",
                          "'(?i)(^|[^\\p{Latin}\\p{N}])' || vk_npat(lit) || '($|[^\\p{Latin}\\p{N}])'"))
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_ph_name(s, names, ph) AS
                   list_transform([s], lambda vk_s:
                       CASE WHEN names IS NULL OR vk_s IS NULL THEN vk_s
                            ELSE list_reduce(list_concat([vk_s], string_split(names, '|')),
                                             lambda vk_a, vk_n: vk_rep_name(vk_a, vk_n, ph)) END)[1]""")
    # A subject template: other recipients' mailbox names (alt, see analyze.prepare) masked, numbers as '#'.
    con.execute(f"CREATE OR REPLACE TEMP MACRO vk_tpl(s, alt) AS vk_tnorm(vk_mask_alt(s, alt, '{MBOX}'))")
    # All replacements in their fixed order: recipient domain, organisation label, host label, organisation prefix,
    # mailbox name, names (the parts of the mailbox name, folded, joined by '|').
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_chain(s, dom, org, host, pfx, mbox, names) AS
                   vk_ph_name(vk_ph_tok(vk_ph_word(vk_ph_word(vk_ph_word(vk_ph_tok(
                       s, dom, '<rcpt-domain>'), org, '<rcpt-org>'), host, '<rcpt-org>'), pfx, '<rcpt-org>'),
                       mbox, '<rcpt-mailbox>'), names, '<rcpt-name>')""")


def build(con, avail: dict) -> None:
    """Create vk_dom (one row per recipient domain), vk_unit (one row per message), vk_campaign_key and vk_cev (every
    analysed record with its campaign). Requires analyze.prepare() to have run on ``con``."""
    load_knowledge(con)
    _load_orgmap(con)
    _macros(con)
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_dom AS
        WITH e AS (
            SELECT coalesce(nullif(rtrim(email_domain, '.'), ''), email_domain) AS dn, email, event, mx, ts_utc
            FROM sg_ev WHERE email_domain IS NOT NULL),
        d AS (
            SELECT dn AS domain, dn, count(DISTINCT email) AS recipients, count(*) AS records,
                   count(*) FILTER (WHERE event IS NULL) AS records_without_event,
                   count(*) FILTER (WHERE mx IS NULL) AS records_without_mx,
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
            FROM e GROUP BY dn),
        mxc AS (
            SELECT dn AS domain, lower(rtrim(trim(mx), '.')) AS mx_host, count(*) AS n
            FROM e WHERE mx <> '' GROUP BY 1, 2),
        mx AS (SELECT domain, mx_host, count(*) OVER (PARTITION BY domain) AS mx_hosts
               FROM mxc QUALIFY row_number() OVER (PARTITION BY domain ORDER BY n DESC, mx_host) = 1),
        o AS (
            SELECT d.*, regexp_extract(d.dn, '([^.]+)$', 1) AS tld, coalesce(m.has_sld, false) AS has_sld,
                   coalesce(m.org_domain, d.dn) AS org_domain, m.sfx_type, m.sfx_note,
                   coalesce(k1.domain, k2.domain) AS consumer_domain   -- the domain itself, else its registrable one
            FROM d LEFT JOIN vk_orgmap m USING (dn)
                   LEFT JOIN kn_consumer k1 ON k1.domain = d.dn
                   LEFT JOIN kn_consumer k2 ON k2.domain = coalesce(m.org_domain, d.dn))
        SELECT o.* EXCLUDE (sfx_type, sfx_note), split_part(o.org_domain, '.', 1) AS org_label,
               c.provider AS mailbox_provider,
               CASE c.kind WHEN 'consumer' THEN 'consumer mailbox' WHEN 'isp' THEN 'ISP mailbox'
                    ELSE coalesce(o.sfx_type, 'organisation or other') END AS domain_type,
               o.sfx_note AS suffix_note,
               CASE WHEN c.country IS NOT NULL THEN c.country
                    WHEN c.provider IS NOT NULL THEN NULL
                    WHEN t.tld IS NOT NULL AND (NOT t.generic_use OR o.has_sld) THEN t.country
                    WHEN o.tld IN ('gov', 'mil') THEN 'United States' END AS country,
               CASE WHEN c.country IS NOT NULL THEN 'mailbox provider''s country'
                    WHEN c.provider IS NOT NULL THEN 'international mailbox provider'
                    WHEN t.tld IS NOT NULL AND (NOT t.generic_use OR o.has_sld) THEN 'country-code TLD'
                    WHEN t.tld IS NOT NULL THEN 'country-code TLD widely used generically'
                    WHEN o.tld IN ('gov', 'mil') THEN 'US-restricted TLD'
                    WHEN regexp_full_match(o.tld, '[a-z]{3,}') AND NOT starts_with(o.tld, 'xn--') THEN 'generic TLD'
                    ELSE 'TLD not in the table' END AS country_basis,
               mx.mx_host, mx.mx_hosts,
               CASE WHEN mx.mx_host IS NULL THEN NULL ELSE coalesce(mxp.provider, 'other (not in the table)') END
                   AS mail_host,
               CASE WHEN mx.mx_host IS NOT NULL THEN 'recorded'
                    WHEN o.records_without_mx = o.records THEN 'not in this export'
                    ELSE 'none recorded' END AS mx_state,
               c.provider IS NOT NULL AS is_mailbox
        FROM o LEFT JOIN kn_consumer c ON c.domain = o.consumer_domain
               LEFT JOIN kn_cctld t ON t.tld = o.tld
               LEFT JOIN mx ON mx.domain = o.domain
               LEFT JOIN vk_mxmap mxp ON mxp.mx_host = mx.mx_host""")

    # From values: address split into local part and domain, the sender's organisation domain, and the local part
    # normalised for grouping.
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_sender AS
        SELECT f.from_addr, f.addr, f.akey, f.bkey, f.flp, f.lp_masked, f.sender AS fsender, f.is_recipient, x.lp_s,
               x.s_dom, CASE WHEN x.s_dom = '' THEN '' ELSE coalesce(o.org_domain, x.s_dom) END AS s_org,
               vk_lpnorm(x.lp_s) AS lp_norm
        FROM vk_from_map f
             CROSS JOIN LATERAL (SELECT CASE WHEN contains(f.addr, '@') THEN regexp_extract(f.addr, '^(.*)@[^@]*$', 1)
                                             ELSE f.addr END AS lp_s,
                                        CASE WHEN contains(f.addr, '@')
                                             THEN rtrim(regexp_extract(f.addr, '@([^@]*)$', 1), '.') ELSE '' END
                                            AS s_dom) x
             LEFT JOIN vk_orgmap o ON o.dn = x.s_dom""")
    # The parts of each recipient mailbox name that can be a name: runs of 2 or more letters ('maria' and 'garcia' in
    # maria.garcia5), unless the run is the whole mailbox name. 'strong' parts are 3 or more letters and not a common
    # word; the others ('li', 'smith') are 'weak' (see vk_unit0). fpart is the part without accents.
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_lpname AS
        WITH p AS (SELECT DISTINCT lp, unnest(regexp_extract_all(lp, '\\p{L}{2,}')) AS part FROM vk_rcpt_norm
                   WHERE lp <> '')
        SELECT p.lp, vk_fold(p.part) AS fpart,
               length(p.part) >= 3 AND w1.w IS NULL AND w2.w IS NULL AS strong
        FROM p LEFT JOIN vk_common w1 ON w1.w = p.part LEFT JOIN vk_common w2 ON w2.w = strip_accents(p.part)
        WHERE p.part <> p.lp""")
    con.execute("ALTER TABLE vk_subject ADD COLUMN IF NOT EXISTS folded VARCHAR")
    con.execute("UPDATE vk_subject SET folded = vk_fold(redacted_lower)")

    # One unit per message (SendGrid's message_id is per recipient). Without a message ID, every record is its own
    # unit so that it can be given a campaign, but only 'processed' records (or every record, when its export has no
    # event column) are counted as messages. The unit's subject and sender come from its 'processed' record when
    # there is one.
    #
    # Subject template: the subject with e-mail-like tokens and other recipients' mailbox names replaced (analyze.
    # prepare), lower-cased, and the recipient's own domain, organisation name, mailbox name and name replaced with
    # placeholders. Numbers become '#'.
    # - The mailbox name (local part) is always replaced wherever the characters around it are not ASCII letters or
    #   digits ('Scan_anna.k_1.pdf', 'Voicemail-anna.k-0042', 'anna.k+invoice'), whatever it is (a role word such as
    #   'info', a first name such as 'mark', one or two letters), so that no template or example subject spells out a
    #   recipient. A mailbox name that is a single word ('info', 'mark') may also stand where other messages of the
    #   campaign have a name; it then takes that placeholder.
    # - Names: every run of 2 or more letters in the mailbox name ('maria' and 'garcia' in maria.garcia5) is a name
    #   part, matched with or without accents ('jose' matches José) wherever the characters around it are not Latin
    #   letters or digits; each becomes <rcpt-name>.
    # - A domain, organisation or name placeholder is kept only when the replaced word differs between the messages
    #   that share the template; otherwise the word is the same for all of them (a brand such as 'Orange', a word
    #   such as 'bill') and the literal is kept. The comparison is made both with and without the common or very
    #   short words ('web', 'li', 'smith') replaced, so such a word neither keeps a placeholder on its own nor splits
    #   its message from the campaign.
    # - When the replaced mailbox name is a word that the subject of most other messages with this template has too
    #   (the 'a' of a recipient a@... in 'You have a new message'), the message keeps that template for grouping;
    #   its own example subject is still masked.
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_unit0 AS
        WITH p AS (
            SELECT message_id AS unit, 'message_id' AS basis, subject, from_addr, email, email_domain
            FROM sg_ev WHERE message_id <> '' AND (subject <> '' OR from_addr <> '')
            QUALIFY row_number() OVER (PARTITION BY message_id
                                       ORDER BY (event = 'processed') DESC NULLS LAST, ts_utc NULLS LAST,
                                                evidence_id, ordinal) = 1
            UNION ALL
            SELECT 'row:' || evidence_id || ':' || ordinal,
                   CASE WHEN event IS NULL THEN 'record' WHEN event = 'processed' THEN 'processed record'
                        ELSE 'other record' END, subject, from_addr, email, email_domain
            FROM sg_ev WHERE coalesce(message_id, '') = '' AND (subject <> '' OR from_addr <> '')),
        a AS (
            SELECT p.unit, p.basis, p.basis <> 'other record' AS counted,
                   coalesce(p.subject, '') AS subject, coalesce(p.from_addr, '') AS from_addr,
                   coalesce(s.addr, '') AS addr, coalesce(s.bkey, '') AS bkey, coalesce(s.fsender, '') AS fsender,
                   coalesce(s.is_recipient, false) AS addr_is_rcpt, coalesce(s.lp_s, '') AS lp_s,
                   coalesce(s.s_dom, '') AS s_dom, coalesce(s.s_org, '') AS s_org, coalesce(s.lp_norm, '') AS lp_norm,
                   coalesce(s.flp, '') AS flp, coalesce(s.lp_masked, false) AS lp_masked,
                   coalesce(r.bkey, '') AS email_key, coalesce(r.lp, '') AS lp,
                   d.dn, d.org_domain AS r_org, coalesce(d.is_mailbox, false) AS r_mailbox, d.org_label,
                   split_part(d.dn, '.', 1) AS host_label,
                   CASE WHEN strpos(d.org_label, '-') > 0 THEN split_part(d.org_label, '-', 1) END AS org_prefix,
                   coalesce(v.redacted, '') AS shown0, coalesce(v.redacted_lower, '') AS s0,
                   coalesce(v.redacted_lower, '') AS s_raw, coalesce(v.folded, '') AS s0f, v.alt, v.alt_w
            FROM p LEFT JOIN vk_dom d ON d.domain = coalesce(nullif(rtrim(p.email_domain, '.'), ''), p.email_domain)
                   LEFT JOIN vk_sender s ON s.from_addr = p.from_addr
                   LEFT JOIN vk_subject v ON v.subject = p.subject
                   LEFT JOIN vk_rcpt_norm r ON r.email = p.email),
        a3 AS (
            SELECT a.*,
                   -- CASE, not AND, so the regular expression is built only for the rows that hold the name
                   CASE WHEN lp <> '' AND contains(s_raw, lp)
                        THEN regexp_matches(s_raw, '{MASK_BEFORE}' || regexp_escape(lp) || '{MASK_AFTER}')
                        ELSE false END AS mb0
            FROM a),
        nm AS (
            SELECT a3.unit,
                   string_agg(n.fpart, '|' ORDER BY length(n.fpart) DESC, n.fpart) FILTER (WHERE n.strong) AS c_name,
                   string_agg(n.fpart, '|' ORDER BY length(n.fpart) DESC, n.fpart) FILTER (WHERE NOT n.strong)
                       AS cc_name
            FROM a3 JOIN vk_lpname n ON n.lp = a3.lp WHERE contains(a3.s0f, n.fpart) GROUP BY a3.unit),
        b0 AS (
            SELECT a3.*, nm.c_name, nm.cc_name,
                   mb0 AND length(lp) >= 2 AND regexp_full_match(lp, '\\p{{L}}+') AS amb,
                   CASE WHEN length(dn) >= 4 AND contains(s0, dn) THEN dn END AS c_dom,
                   CASE WHEN length(org_label) >= 2 AND contains(s0, org_label)
                             AND regexp_full_match(org_label, '[a-z0-9-]+') THEN org_label END AS x_org,
                   CASE WHEN host_label <> org_label AND length(host_label) >= 2 AND contains(s0, host_label)
                             AND regexp_full_match(host_label, '[a-z0-9-]+') THEN host_label END AS x_host,
                   CASE WHEN length(org_prefix) >= 3 AND contains(s0, org_prefix)
                             AND regexp_full_match(org_prefix, '[a-z0-9]+') THEN org_prefix END AS x_pfx
            FROM a3 LEFT JOIN nm USING (unit)),
        -- c_*: candidates that are not common words (and long enough); cc_*: the others ('weak').
        b AS (
            SELECT b0.*,
                   CASE WHEN w1.w IS NULL THEN x_org END AS c_org, CASE WHEN w1.w IS NOT NULL THEN x_org END AS cc_org,
                   CASE WHEN w2.w IS NULL THEN x_host END AS c_host,
                   CASE WHEN w2.w IS NOT NULL THEN x_host END AS cc_host,
                   CASE WHEN w3.w IS NULL AND length(x_pfx) >= 4 THEN x_pfx END AS c_pfx,
                   CASE WHEN w3.w IS NOT NULL OR length(x_pfx) < 4 THEN x_pfx END AS cc_pfx,
                   CASE WHEN mb0 THEN lp END AS c_mbox
            FROM b0 LEFT JOIN vk_common w1 ON w1.w = b0.x_org LEFT JOIN vk_common w2 ON w2.w = b0.x_host
                    LEFT JOIN vk_common w3 ON w3.w = b0.x_pfx),
        c1 AS (SELECT b.*, vk_ph_tok(s0, c_dom, '<rcpt-domain>') AS s1 FROM b),
        c2 AS (SELECT c1.*, vk_ph_word(s1, c_org, '<rcpt-org>') AS s2 FROM c1),
        c3 AS (SELECT c2.*, vk_ph_word(s2, c_host, '<rcpt-org>') AS s3 FROM c2),
        c4 AS (SELECT c3.*, vk_ph_word(s3, c_pfx, '<rcpt-org>') AS s4 FROM c3),
        c5 AS (SELECT c4.*, vk_ph_tok(s4, c_mbox, '<rcpt-mailbox>') AS s5 FROM c4),
        c6 AS (SELECT c5.*, vk_ph_name(s5, c_name, '<rcpt-name>') AS s6 FROM c5),
        f AS (
            SELECT c6.*, s1 <> s0 AS f_dom, s4 <> s1 AS f_org, s6 <> s5 AS f_name,
                   CASE WHEN s1 <> s0 THEN c_dom END AS l_dom,
                   CASE WHEN s4 <> s1 THEN concat_ws('|', CASE WHEN s2 <> s1 THEN c_org END,
                                                     CASE WHEN s3 <> s2 THEN c_host END,
                                                     CASE WHEN s4 <> s3 THEN c_pfx END) END AS l_org,
                   CASE WHEN s6 <> s5 THEN c_name END AS l_name,
                   CASE WHEN s0 = '' THEN '' WHEN s6 <> s0 THEN vk_tpl(s6, alt) ELSE vk_tpl(s0, alt) END AS pt,
                   nullif(concat_ws('|', coalesce(c_org, cc_org), coalesce(c_host, cc_host), coalesce(c_pfx, cc_pfx)),
                          '') AS la_org,
                   CASE WHEN amb THEN vk_fold(lp) ELSE nullif(concat_ws('|', c_name, cc_name), '') END AS la_name
            FROM c6),
        f2 AS (
            -- pt_all: the template with every candidate replaced, the weak ones too (a single-word mailbox name as
            -- a name).
            SELECT f.*,
                   CASE WHEN coalesce(cc_org, cc_host, cc_pfx, cc_name) IS NULL AND NOT amb THEN pt
                        ELSE vk_tpl(vk_chain(s0, c_dom, coalesce(c_org, cc_org), coalesce(c_host, cc_host),
                                             coalesce(c_pfx, cc_pfx), CASE WHEN amb THEN NULL ELSE c_mbox END,
                                             la_name), alt) END AS pt_all
            FROM f),
        pv AS (
            SELECT pt, coalesce(min(l_dom) <> max(l_dom), false) AS var_dom,
                   coalesce(min(l_org) <> max(l_org), false) AS var_org,
                   coalesce(min(l_name) <> max(l_name), false) AS var_name
            FROM f2 WHERE f_dom OR f_org OR f_name GROUP BY pt),
        pva AS (
            SELECT pt_all, coalesce(min(c_dom) <> max(c_dom), false) AS var_dom_a,
                   coalesce(min(la_org) <> max(la_org), false) AS var_org_a,
                   coalesce(min(la_name) <> max(la_name), false) AS var_name_a
            FROM f2 WHERE coalesce(c_dom, la_org, la_name) IS NOT NULL GROUP BY pt_all),
        g0 AS (
            SELECT f2.*,
                   f_dom AND (coalesce(pv.var_dom, false) OR coalesce(pva.var_dom_a, false)) AS k_dom,
                   f_org AND (coalesce(pv.var_org, false) OR coalesce(pva.var_org_a, false)) AS k_org,
                   mb0 AS k_mbox,
                   f_name AND (coalesce(pv.var_name, false) OR coalesce(pva.var_name_a, false)) AS k_name,
                   coalesce(cc_org, cc_host, cc_pfx) IS NOT NULL AND coalesce(pva.var_org_a, false) AS kw_org,
                   cc_name IS NOT NULL AND coalesce(pva.var_name_a, false) AS kw_name
            FROM f2 LEFT JOIN pv USING (pt) LEFT JOIN pva USING (pt_all)),
        g AS (
            SELECT g0.*, CASE WHEN k_dom THEN c_dom END AS ko_dom,
                   CASE WHEN k_org AND s2 <> s1 THEN c_org WHEN kw_org THEN cc_org END AS ko_org,
                   CASE WHEN k_org AND s3 <> s2 THEN c_host WHEN kw_org THEN cc_host END AS ko_host,
                   CASE WHEN k_org AND s4 <> s3 THEN c_pfx WHEN kw_org THEN cc_pfx END AS ko_pfx,
                   CASE WHEN k_mbox THEN c_mbox END AS ko_mbox,
                   nullif(concat_ws('|', CASE WHEN k_name THEN c_name END, CASE WHEN kw_name THEN cc_name END), '')
                       AS ko_name,
                   -- the names with every weak part replaced as well (the alternative template)
                   nullif(concat_ws('|', CASE WHEN k_name THEN c_name END, cc_name), '') AS ka_name,
                   k_dom OR k_org OR k_mbox OR k_name OR kw_org OR kw_name AS kept
            FROM g0)
        SELECT g.*,
               CASE WHEN trim(subject) = '' THEN {_lit(NO_SUBJECT)}
                    WHEN f_dom = k_dom AND f_org = k_org AND f_name = k_name AND NOT kw_org AND NOT kw_name THEN pt
                    ELSE vk_tpl(vk_chain(s0, ko_dom, ko_org, ko_host, ko_pfx, ko_mbox, ko_name), alt) END AS t1,
               CASE WHEN trim(subject) <> '' AND coalesce(cc_org, cc_host, cc_pfx, cc_name) IS NOT NULL
                    THEN vk_tpl(vk_chain(s0, ko_dom, coalesce(ko_org, cc_org), coalesce(ko_host, cc_host),
                                         coalesce(ko_pfx, cc_pfx), ko_mbox, ka_name), alt) END AS t_alt,
               CASE WHEN trim(subject) <> '' AND amb
                    THEN vk_tpl(vk_chain(s0, ko_dom, ko_org, ko_host, ko_pfx, NULL, vk_fold(lp)), alt) END AS t_nm,
               CASE WHEN trim(subject) <> '' AND k_mbox
                    THEN vk_tpl(vk_chain(s0, ko_dom, ko_org, ko_host, ko_pfx, NULL, ko_name), alt) END AS t_lit,
               CASE WHEN trim(subject) <> '' AND alt_w IS NOT NULL
                    THEN vk_tpl(vk_mask_alt(vk_chain(s0, ko_dom, ko_org, ko_host, ko_pfx, ko_mbox, ko_name), alt_w,
                                            '<rcpt-name>'), alt) END AS t_cn
        FROM g""")
    # Choose each message's template among its alternatives, then its sender key.
    #
    # Sender key: the From address with numbers and ID-like parts of the local part as '#' and subdomains folded into
    # the registrable domain. A local part that is a recipient's mailbox name (vk_from_map.lp_masked: one masked
    # wherever it appears, or one the From address is personalised with) becomes <rcpt-mailbox>.
    # A template sent from several From addresses that are each one-off (at most ONE_OFF_UNITS messages with it), or
    # from ONE_OFF_MIN or more addresses at one organisation domain none of which sent most of them (rotated
    # senders), is one campaign from '<various From addresses>@domain' ('@<several domains>' across domains) when
    # those senders do not already share one key. A From address that is a recipient address joins it only when it is
    # a one-off itself.
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_unit AS
        WITH kt AS (SELECT DISTINCT t1 FROM vk_unit0 WHERE kept),
        ktu AS (SELECT t1, count(*) AS n FROM vk_unit0 WHERE kept AND NOT amb GROUP BY 1),
        ktp AS (SELECT t1, count(*) AS n FROM vk_unit0 WHERE NOT k_mbox GROUP BY 1),
        ktm AS (SELECT t1, count(*) AS n FROM vk_unit0 WHERE k_mbox GROUP BY 1),
        h1 AS (
            SELECT u.*, coalesce(u.t_alt <> u.t1 AND kt.t1 IS NOT NULL, false) AS use_alt,
                   coalesce(u.t_nm <> u.t1, false) AND coalesce(un.n, 0) > coalesce(u1.n, 0) AS nm_ok,
                   coalesce(u.t_lit <> u.t1, false) AND coalesce(pl.n, 0) > coalesce(ms.n, 0) AS lit_ok,
                   coalesce(u.t_cn <> u.t1, false) AND coalesce(uc.n, 0) > coalesce(u1.n, 0) AS cn_ok
            FROM vk_unit0 u LEFT JOIN kt ON kt.t1 = u.t_alt LEFT JOIN ktu un ON un.t1 = u.t_nm
                 LEFT JOIN ktu u1 ON u1.t1 = u.t1 LEFT JOIN ktp pl ON pl.t1 = u.t_lit LEFT JOIN ktm ms ON ms.t1 = u.t1
                 LEFT JOIN ktu uc ON uc.t1 = u.t_cn),
        h2 AS (
            SELECT h1.*, NOT use_alt AND nm_ok AS use_nm, NOT use_alt AND NOT nm_ok AND cn_ok AS use_cn,
                   NOT use_alt AND NOT nm_ok AND NOT cn_ok AND lit_ok AS use_lit FROM h1),
        h AS (
            SELECT h2.*,
                   CASE WHEN use_alt THEN t_alt WHEN use_nm THEN t_nm WHEN use_cn THEN t_cn WHEN use_lit THEN t_lit
                        ELSE t1 END AS template,
                   vk_mask_alt(CASE WHEN use_alt THEN vk_chain(shown0, ko_dom, coalesce(ko_org, cc_org),
                                                               coalesce(ko_host, cc_host), coalesce(ko_pfx, cc_pfx),
                                                               ko_mbox, ka_name)
                                    WHEN use_nm
                                    THEN vk_chain(shown0, ko_dom, ko_org, ko_host, ko_pfx, NULL, vk_fold(lp))
                                    WHEN use_cn THEN vk_mask_alt(vk_chain(shown0, ko_dom, ko_org, ko_host, ko_pfx,
                                                                          ko_mbox, ko_name), alt_w, '<rcpt-name>')
                                    WHEN NOT kept THEN shown0
                                    ELSE vk_chain(shown0, ko_dom, ko_org, ko_host, ko_pfx, ko_mbox, ko_name) END,
                               alt, {_lit(MBOX)}) AS subject_shown,
                   k_dom AS p_dom,
                   k_org OR kw_org OR (use_alt AND coalesce(cc_org, cc_host, cc_pfx) IS NOT NULL) AS p_org,
                   k_mbox AND NOT use_lit AND NOT use_nm AS p_mbox,
                   k_name OR kw_name OR use_nm OR use_cn OR (use_alt AND cc_name IS NOT NULL) AS p_name
            FROM h2),
        -- A template without <rcpt-name>, from a sender that also sent a template with <rcpt-name> placeholders,
        -- joins that template when it matches it with one word (or <rcpt-mailbox>) in place of each <rcpt-name>, the
        -- rest (other placeholders included) being the same, and matches no other such template of the sender:
        -- 'dear kenji chen, ...' to kchen@..., or 'dear <rcpt-mailbox> chen, ...' to kenji@..., whose mailbox names
        -- do not spell the whole name.
        nt AS (
            SELECT DISTINCT lp_norm, s_org, template,
                   string_split(template, '<rcpt-name>')[1] AS t_pre, string_split(template, '<rcpt-name>')[-1] AS t_suf,
                   '^' || replace(regexp_escape(template), regexp_escape('<rcpt-name>'),
                                  '(?:[^\\s<>]+|<rcpt-mailbox>)') || '$' AS t_re
            FROM h WHERE kept AND strpos(template, '<rcpt-name>') > 0),
        hn AS (
            SELECT h.unit, min(nt.template) AS n_template, count(*) AS n_match
            FROM h JOIN nt ON nt.lp_norm = h.lp_norm AND nt.s_org = h.s_org
            WHERE strpos(h.template, '<rcpt-name>') = 0
                  AND starts_with(h.template, nt.t_pre) AND ends_with(h.template, nt.t_suf)
                  AND regexp_full_match(h.template, nt.t_re)
            GROUP BY 1),
        hs AS (
            SELECT h.* REPLACE (CASE WHEN hn.n_match = 1 THEN hn.n_template ELSE h.template END AS template)
            FROM h LEFT JOIN hn USING (unit)),
        k0 AS (SELECT hs.*, hs.addr <> '' AND NOT hs.addr_is_rcpt AND hs.lp_masked AS lp_rcpt FROM hs),
        k AS (
            SELECT k0.*, CASE WHEN lp_rcpt THEN {_lit(MBOX)} ELSE lp_norm END AS lp_key,
                   (CASE WHEN lp_rcpt THEN {_lit(MBOX)} ELSE lp_norm END)
                       || CASE WHEN s_org <> '' THEN '@' || s_org ELSE '' END AS fixed0,
                   addr <> '' AND s_org <> '' AND r_org IS NOT NULL AND s_org = r_org AS in_rcpt,
                   bkey <> '' AND bkey = email_key AS self
            FROM k0),
        gf AS (
            SELECT fixed0, template, bool_or(NOT in_rcpt) AS has_out, bool_and(self) AS all_self,
                   bool_or(addr_is_rcpt) AS rcpt_fixed
            FROM k WHERE addr <> '' GROUP BY 1, 2),
        gl AS (
            SELECT lp_key, template, count(DISTINCT s_org) > 1 AS multi_org, bool_or(addr_is_rcpt) AS rcpt_lp
            FROM k WHERE in_rcpt GROUP BY 1, 2),
        -- messages per From address and template (counted units; every unit when none is counted)
        ga AS (
            SELECT addr, template, coalesce(nullif(count(*) FILTER (WHERE counted), 0), count(*)) AS addr_units
            FROM k WHERE addr <> '' GROUP BY 1, 2),
        z0 AS (
            SELECT k.*, ga.addr_units,
                   CASE WHEN k.addr = '' THEN 'no address' WHEN gf.has_out THEN 'address'
                        WHEN coalesce(gl.multi_org, false) THEN 'own organisation domain'
                        WHEN gf.all_self THEN 'own address' ELSE 'address' END AS key_kind,
                   k.addr <> '' AND (gf.has_out OR NOT coalesce(gl.multi_org, false)) AND NOT gf.all_self
                       AND gf.rcpt_fixed AS masked_fixed,
                   CASE WHEN k.addr = '' THEN CASE WHEN trim(k.from_addr) = '' THEN {_lit(NO_SENDER)}
                                                   ELSE vk_mask_tok(k.fsender, k.lp, {_lit(MBOX)}) END
                        WHEN gf.has_out THEN (CASE WHEN gf.rcpt_fixed THEN {_lit(RCPT_MASK)} ELSE k.lp_key END)
                                             || CASE WHEN k.s_org <> '' THEN '@' || k.s_org ELSE '' END
                        WHEN coalesce(gl.multi_org, false) THEN (CASE WHEN gl.rcpt_lp THEN {_lit(RCPT_MASK)}
                                                                      ELSE k.lp_key END) || '@' || {_lit(OWN_DOMAIN)}
                        WHEN gf.all_self THEN {_lit(WITHHELD)}
                        ELSE (CASE WHEN gf.rcpt_fixed THEN {_lit(RCPT_MASK)} ELSE k.lp_key END)
                             || CASE WHEN k.s_org <> '' THEN '@' || k.s_org ELSE '' END END AS key0
            FROM k LEFT JOIN gf ON gf.fixed0 = k.fixed0 AND gf.template = k.template
                   LEFT JOIN gl ON gl.lp_key = k.lp_key AND gl.template = k.template
                   LEFT JOIN ga ON ga.addr = k.addr AND ga.template = k.template),
        -- One-off senders: a From address used for at most ONE_OFF_UNITS messages with this template.
        z1 AS (
            SELECT z0.*, key_kind = 'address' AND addr_units <= {ONE_OFF_UNITS} AS one_off FROM z0),
        -- Rotated senders: ONE_OFF_MIN or more From addresses at one organisation domain with this template, none of
        -- which sent most of its messages (From addresses that are recipient addresses are left out).
        gr AS (
            SELECT s_org, template, count(DISTINCT addr) >= {ONE_OFF_MIN}
                       AND 2 * max(addr_units) <= coalesce(nullif(count(*) FILTER (WHERE counted), 0), count(*))
                       AS rotated
            FROM z1 WHERE key_kind = 'address' AND NOT masked_fixed AND s_org <> '' GROUP BY 1, 2),
        z AS (
            SELECT z1.*, (one_off OR (coalesce(gr.rotated, false) AND NOT masked_fixed)) AS various_cand
            FROM z1 LEFT JOIN gr ON gr.s_org = z1.s_org AND gr.template = z1.template AND z1.key_kind = 'address'),
        -- From addresses taken from the recipient list (masked) at several domains, with one template: one campaign.
        -- Candidates of a template from ONE_OFF_MIN or more From addresses that are not recipient addresses and do
        -- not share one key: one campaign, which one-off recipient addresses join.
        gm AS (SELECT template, count(DISTINCT s_org) FILTER (WHERE masked_fixed) > 1 AS several,
                      count(DISTINCT addr) FILTER (WHERE various_cand AND NOT masked_fixed) >= {ONE_OFF_MIN}
                          AND count(DISTINCT fixed0) FILTER (WHERE various_cand) > 1 AS various,
                      count(DISTINCT s_org) FILTER (WHERE various_cand) > 1 AS various_several
               FROM z WHERE masked_fixed OR various_cand GROUP BY 1)
        SELECT z.unit, z.basis, z.counted, z.template, z.subject_shown,
               CASE WHEN coalesce(gm.various, false) AND z.various_cand
                    THEN {_lit(VARIOUS)} || CASE WHEN gm.various_several THEN {_lit('@' + SEVERAL_DOMAINS)}
                                                 WHEN z.s_org <> '' THEN '@' || z.s_org ELSE '' END
                    WHEN z.masked_fixed AND gm.several THEN {_lit(RCPT_MASK + '@' + SEVERAL_DOMAINS)}
                    ELSE z.key0 END AS sender_key,
               z.key_kind,
               strpos(z.s0, '<email>') > 0 AS p_email, z.p_dom AS p_domain, z.p_org, z.p_mbox AS p_mailbox, z.p_name,
               z.in_rcpt AND NOT z.r_mailbox AND NOT z.self AS sender_in_rcpt_domain,
               z.self AS sender_is_rcpt, z.in_rcpt AND z.r_mailbox AND NOT z.self AS sender_in_rcpt_mailbox_domain,
               z.addr, CASE WHEN z.lp_rcpt THEN {_lit(MBOX)} ELSE z.lp_s END AS lp_s, z.lp_norm, z.s_dom, z.s_org,
               z.addr_is_rcpt, z.lp_rcpt
        FROM z LEFT JOIN gm ON gm.template = z.template""")
    con.execute("DROP TABLE vk_unit0")
    # Every message whose From address is a recipient address of the case, or whose local part is a recipient's
    # mailbox name, must have a masked sender key (it is shown and hashed into the campaign key).
    leaked = con.execute("SELECT count(*) FROM vk_unit WHERE (addr_is_rcpt OR lp_rcpt) "
                         "AND NOT starts_with(sender_key, '<')").fetchone()[0]
    if leaked:
        raise RuntimeError(f"internal check failed: {leaked:,} messages from a recipient address or mailbox name have "
                           f"an unmasked sender key")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_cev0 AS
        SELECT e.evidence_id, e.ordinal, e.record_id, e.ts_utc, e.event, e.message_id, e.msg_root,
               e.recv_message_id, e.email, e.email_domain,
               coalesce(nullif(rtrim(e.email_domain, '.'), ''), e.email_domain) AS dn, e.from_addr,
               e.originating_ip, e.url_domain, coalesce(k.masked, e.url_domain) AS url_host, e.template_id,
               e.category, coalesce(u.sender_key, '(no sender or subject)') AS sender_key,
               coalesce(u.template, '(no sender or subject)') AS template
        FROM sg_ev e LEFT JOIN vk_unit u
             ON u.unit = CASE WHEN coalesce(e.message_id, '') <> '' THEN e.message_id
                              ELSE 'row:' || e.evidence_id || ':' || e.ordinal END
             LEFT JOIN vk_click k ON k.evidence_id = e.evidence_id AND k.ordinal = e.ordinal""")
    # Campaign IDs (C0001 ...) are numbered by first send, so they change when evidence is added. The campaign key is
    # a SHA-256 of the grouping (the sender key and the template), both already masked: a From address that is a
    # recipient address is in it only as '<recipient address>', so the key cannot be used to test guesses of it. It
    # changes only if added evidence changes the grouping.
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_campaign_key0 AS
        SELECT sender_key AS sender, template,
               row_number() OVER (ORDER BY first_processed NULLS LAST, first_any NULLS LAST, sender, template) AS cid,
               sha256(sender_key || chr(10) || template) AS template_key
        FROM (SELECT sender_key, template, min(ts_utc) FILTER (WHERE event = 'processed') AS first_processed,
                     min(ts_utc) AS first_any
              FROM vk_cev0 GROUP BY 1, 2)""")
    # The campaign key is the first 12 hex digits of the hash; only keys that collide with another campaign's take
    # 16 digits (then all 64), so a collision never changes the other campaigns' keys.
    a, b = CAMPAIGN_KEY_LENGTHS
    con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_campaign_key AS
                    SELECT * EXCLUDE (ka, kb),
                           CASE WHEN count(*) OVER (PARTITION BY ka) = 1 THEN ka
                                WHEN count(*) OVER (PARTITION BY kb) = 1 THEN kb ELSE template_key END AS campaign_key
                    FROM (SELECT *, left(template_key, {a}) AS ka, left(template_key, {b}) AS kb
                          FROM vk_campaign_key0)""")
    con.execute("DROP TABLE vk_campaign_key0")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_cev AS
        SELECT c.*, k.cid, printf('C%04d', k.cid) AS campaign_id, k.template_key, k.campaign_key
        FROM vk_cev0 c JOIN vk_campaign_key k ON k.sender = c.sender_key AND k.template = c.template""")
    con.execute("DROP TABLE vk_cev0")
    n_ev, n_cev = con.execute("SELECT (SELECT count(*) FROM sg_ev), (SELECT count(*) FROM vk_cev)").fetchone()
    if n_ev != n_cev:
        raise RuntimeError(f"internal check failed: {n_ev:,} analysed records but {n_cev:,} assigned to campaigns")


def _evc(ev: bool, expr: str) -> str:
    """An event-based aggregate over records: NULL when none of the group's records has an event column."""
    if not ev:
        return "NULL"
    return f"CASE WHEN count(*) FILTER (WHERE event IS NULL) = count(*) THEN NULL ELSE {expr} END"


def _campaigns(con, avail: dict, ev: bool, top: int) -> dict:
    P = _evc(ev, "count(*) FILTER (WHERE event = 'processed')")

    def has(*fields) -> bool:   # some export has a column for one of the fields
        return any(avail[f]["state"] != "none" for f in fields)

    def col(expr: str, *fields) -> str:   # a count that needs a column: NULL when no export has it
        return expr if has(*fields) else "CAST(NULL AS BIGINT)"

    def f(cond: str, distinct_email: bool = False) -> str:
        return _evc(ev, f"count(DISTINCT email) FILTER (WHERE email <> '' AND {cond})" if distinct_email
                    else f"count(*) FILTER (WHERE {cond})")
    mask, own, several, various = _lit(RCPT_MASK), _lit(OWN_DOMAIN), _lit("@" + SEVERAL_DOMAINS), _lit(VARIOUS)
    mbox = _lit(MBOX)
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_campaign AS
        WITH c AS (
            SELECT cid, campaign_id, sender_key, template, any_value(template_key) AS template_key,
                   any_value(campaign_key) AS campaign_key, {P} AS processed, count(*) AS records,
                   count(*) FILTER (WHERE event IS NULL) AS records_without_event,
                   count(DISTINCT email) FILTER (WHERE email <> '') AS recipients,
                   count(DISTINCT dn) AS recipient_domains,
                   {col(f"count(DISTINCT {REQUEST_KEY}) FILTER (WHERE {REQUEST_KEY} <> '')", "message_id",
                        "recv_message_id")} AS request_keys,
                   {col("count(DISTINCT originating_ip) FILTER (WHERE originating_ip <> '')", "originating_ip")}
                       AS originating_ips,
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
                   {col("count(DISTINCT url_host)", "url")} AS link_domains,
                   {col("count(DISTINCT template_id) FILTER (WHERE template_id <> '')", "template_id")}
                       AS template_ids,
                   min(ts_utc) FILTER (WHERE event = 'processed') AS first_processed_utc,
                   max(ts_utc) FILTER (WHERE event = 'processed') AS last_processed_utc,
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM vk_cev GROUP BY cid, campaign_id, sender_key, template),
        ip AS (SELECT cid, originating_ip FROM (SELECT cid, originating_ip, count(*) n FROM vk_cev
                                               WHERE originating_ip <> '' GROUP BY 1, 2)
               QUALIFY row_number() OVER (PARTITION BY cid ORDER BY n DESC, originating_ip) = 1),
        u AS (SELECT k.cid, u.* FROM vk_unit u JOIN vk_campaign_key k ON k.sender = u.sender_key
                                                                       AND k.template = u.template),
        ex AS (SELECT cid, subject_shown, count(*) FILTER (WHERE counted) AS n, count(*) AS n_all FROM u
               GROUP BY 1, 2),
        ex1 AS (SELECT cid, subject_shown FROM ex
                QUALIFY row_number() OVER (PARTITION BY cid ORDER BY n DESC, n_all DESC, subject_shown) = 1),
        nv AS (SELECT cid, count(*) AS subject_variants FROM ex GROUP BY 1),
        pz AS (SELECT cid, count(*) FILTER (WHERE counted) AS units,
                      count(*) FILTER (WHERE counted AND basis <> 'message_id') AS units_without_message_id,
                      count(*) FILTER (WHERE counted AND (p_email OR p_domain OR p_org OR p_mailbox OR p_name))
                          AS personalised,
                      count(*) FILTER (WHERE counted AND sender_in_rcpt_domain) AS sender_in_rcpt_domain,
                      count(DISTINCT addr) FILTER (WHERE addr <> '') AS from_addresses,
                      count(DISTINCT addr) FILTER (WHERE addr_is_rcpt) AS rcpt_from_addresses,
                      count(DISTINCT lp_s) FILTER (WHERE addr <> '') AS n_local,
                      min(lp_s) FILTER (WHERE addr <> '') AS a_local,
                      count(DISTINCT s_dom) FILTER (WHERE s_dom <> '') AS n_sdom,
                      min(s_dom) FILTER (WHERE s_dom <> '') AS a_sdom, min(s_org) FILTER (WHERE s_org <> '') AS a_sorg,
                      count(DISTINCT s_org) FILTER (WHERE s_org <> '') AS n_sorg, min(key_kind) AS key_kind
               FROM u GROUP BY 1),
        pa AS (SELECT cid, max(n) AS max_addr_units
               FROM (SELECT cid, addr, coalesce(nullif(count(*) FILTER (WHERE counted), 0), count(*)) AS n FROM u
                     WHERE addr <> '' GROUP BY 1, 2) GROUP BY 1),
        s AS (
            SELECT c.cid,
                   CASE WHEN pz.key_kind IS NULL OR pz.key_kind IN ('no address', 'own address')
                             OR ends_with(c.sender_key, {several}) OR starts_with(c.sender_key, {various})
                        THEN c.sender_key
                        ELSE (CASE WHEN starts_with(c.sender_key, {mask}) THEN {mask}
                                   WHEN starts_with(c.sender_key, {mbox}) THEN {mbox}
                                   WHEN pz.n_local = 1 THEN pz.a_local
                                   ELSE coalesce(nullif(regexp_extract(c.sender_key, '^(.*)@[^@]*$', 1), ''),
                                                 c.sender_key) END)
                             || CASE WHEN pz.key_kind = 'own organisation domain' THEN '@' || {own}
                                     WHEN pz.n_sdom = 1 THEN '@' || pz.a_sdom
                                     WHEN pz.n_sdom > 1 THEN '@' || pz.a_sorg ELSE '' END END AS sender,
                   concat_ws('; ',
                       CASE WHEN pz.key_kind = 'own address' THEN 'From was each recipient''s own address' END,
                       CASE WHEN pz.key_kind = 'own organisation domain'
                            THEN 'From domain was each recipient''s own organisation domain' END,
                       CASE WHEN starts_with(c.sender_key, {mask})
                            THEN 'also a recipient address in this case, listed in the restricted export' END,
                       CASE WHEN starts_with(c.sender_key, {mbox})
                            THEN 'the local part is a recipient''s mailbox name' END,
                       CASE WHEN starts_with(c.sender_key, {various})
                            THEN 'various senders: ' || pz.from_addresses || ' From addresses, none used for more than '
                                 || pa.max_addr_units || ' of the ' || pz.units || ' messages with this subject'
                                 || CASE WHEN pz.rcpt_from_addresses > 0
                                         THEN ', ' || pz.rcpt_from_addresses || ' of them also recipient addresses in '
                                              || 'this case, listed in the restricted export' ELSE '' END
                            WHEN pz.from_addresses > 1 THEN pz.from_addresses || ' From addresses' END,
                       CASE WHEN ends_with(c.sender_key, {several}) THEN 'at ' || pz.n_sorg || ' domains' END,
                       CASE WHEN pz.n_local > 1 AND NOT starts_with(c.sender_key, {mask})
                                 AND contains(c.sender_key, '#') THEN 'numbers and IDs in the local part shown as #'
                            END,
                       CASE WHEN pz.n_sdom > 1 AND pz.key_kind = 'address' AND NOT ends_with(c.sender_key, {several})
                                 AND NOT starts_with(c.sender_key, {various})
                            THEN 'subdomains folded into ' || pz.a_sorg END) AS sender_note
            FROM c LEFT JOIN pz USING (cid) LEFT JOIN pa USING (cid))
        SELECT c.*, s.sender, s.sender_note, coalesce(pz.from_addresses, 0) AS from_addresses,
               ip.originating_ip AS top_originating_ip, ex1.subject_shown AS example_subject,
               coalesce(nv.subject_variants, 0) AS subject_variants, coalesce(pz.units, 0) AS units,
               coalesce(pz.units_without_message_id, 0) AS units_without_message_id,
               coalesce(pz.personalised, 0) AS personalised_units,
               coalesce(pz.sender_in_rcpt_domain, 0) AS sender_in_rcpt_domain_units,
               CASE WHEN c.processed IS NOT NULL AND c.first_processed_utc IS NOT NULL
                         AND c.last_processed_utc > c.first_processed_utc
                    THEN round(c.processed / (epoch(c.last_processed_utc) - epoch(c.first_processed_utc)) * 60, 1)
                    END AS processed_per_minute
        FROM c LEFT JOIN s USING (cid) LEFT JOIN ip USING (cid) LEFT JOIN ex1 USING (cid) LEFT JOIN nv USING (cid)
               LEFT JOIN pz USING (cid)""")
    # Language and script per campaign, from its most common example subject (placeholders left out), guessed once
    # per distinct subject.
    subjects = [r[0] for r in con.execute("SELECT DISTINCT coalesce(example_subject, '') FROM vk_campaign "
                                          "ORDER BY 1").fetchall()]
    guesses = []
    for subj in subjects:
        text = _PLACEHOLDER.sub(" ", subj)
        code, conf, basis = lang.guess(text) if text.strip() else ("und", "low", "no subject")
        guesses.append((code, conf, basis, lang.main_script(text)))
    _load(con, "vk_subjlang", [("example_subject", "VARCHAR", subjects),
                               ("lang", "VARCHAR", [g[0] for g in guesses]),
                               ("lang_confidence", "VARCHAR", [g[1] for g in guesses]),
                               ("lang_basis", "VARCHAR", [g[2] for g in guesses]),
                               ("script", "VARCHAR", [g[3] for g in guesses])])
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_clang AS
                   SELECT c.cid, l.lang, l.lang_confidence, l.lang_basis, l.script
                   FROM vk_campaign c JOIN vk_subjlang l ON l.example_subject = coalesce(c.example_subject, '')""")
    names = sorted(lang.LANG_NAMES.items())
    _load(con, "kn_lang", [("lang", "VARCHAR", [k for k, _ in names]), ("language", "VARCHAR", [v for _, v in names])])
    sql = """
        SELECT c.campaign_id, c.campaign_key, c.sender, c.sender_note, c.sender_key, c.from_addresses, c.template,
               c.example_subject, c.subject_variants, l.lang, n.language, l.lang_confidence, l.lang_basis, l.script,
               c.processed, c.records, c.records_without_event, c.recipients, c.recipient_domains, c.request_keys,
               c.originating_ips, c.top_originating_ip, c.delivered, c.bounced_or_blocked, c.dropped, c.deferred,
               c.recipients_failed, c.openers, c.clickers, c.clicks, c.spam_reports, c.unsubscribes, c.link_domains,
               c.template_ids, c.units, c.units_without_message_id, c.personalised_units,
               c.sender_in_rcpt_domain_units, c.processed_per_minute, c.first_processed_utc, c.last_processed_utc,
               c.first_utc, c.last_utc, c.template_key
        FROM vk_campaign c JOIN vk_clang l USING (cid) LEFT JOIN kn_lang n USING (lang)
        ORDER BY c.cid"""
    by_volume = sql.replace("ORDER BY c.cid", "ORDER BY c.processed DESC NULLS LAST, c.records DESC, c.cid")
    na = _na(avail, request_keys=("message_id", "recv_message_id"), originating_ips="originating_ip",
             top_originating_ip="originating_ip", link_domains="url", template_ids="template_id",
             **{c: "event" for c in ("processed", "delivered", "bounced_or_blocked", "dropped", "deferred",
                                     "recipients_failed", "openers", "clickers", "clicks", "spam_reports",
                                     "unsubscribes", "processed_per_minute", "first_processed_utc",
                                     "last_processed_utc")})
    inv = _inventory(con, by_volume, top, times=("first_processed_utc", "last_processed_utc", "first_utc",
                                                  "last_utc"), na=na)
    inv["sql"] = sql
    return inv


def analyze(con, avail: dict, top: int) -> dict:
    """The targeting tables. Call build() first."""
    ev = _ev(avail)
    has_email = avail["email"]["state"] != "none"
    has_content = avail["subject"]["state"] != "none" or avail["from_addr"]["state"] != "none"
    has_mx = avail["mx"]["state"] != "none"

    def s(col: str) -> str:   # an event-based sum over vk_dom rows (NULL when none of their records has an event)
        return f"CASE WHEN sum(records_without_event) = sum(records) THEN NULL ELSE sum({col}) END" if ev else "NULL"

    def e(col: str) -> str:   # the same for one vk_dom row
        return f"CASE WHEN records_without_event = records THEN NULL ELSE {col} END" if ev else "NULL"
    P = s("processed")
    rwe = "sum(records_without_event) AS records_without_event"
    out: dict = {"evaluable": {"recipients": has_email, "campaigns": has_content, "events": ev, "mx": has_mx},
                 "partial": {f: avail[f]["missing_in"] for f in ("event", "mx", "email", "subject", "from_addr",
                                                                 "originating_ip", "url", "template_id",
                                                                 "message_id") if avail[f]["state"] == "some"},
                 "knowledge_compiled": knowledge.COMPILED}
    out["domain_types"] = _rows(con, f"""
        SELECT domain_type, count(*) AS domains, sum(recipients) AS recipients, {P} AS processed,
               {s('delivered')} AS delivered, {s('bounced_or_blocked')} AS bounced_or_blocked,
               {s('dropped')} AS dropped, {s('openers')} AS openers, {s('clickers')} AS clickers, {rwe}
        FROM vk_dom GROUP BY 1 ORDER BY recipients DESC, domain_type""")
    out["mailbox_providers"] = _inventory(con, f"""
        SELECT mailbox_provider AS provider, min(domain_type) AS kind, count(*) AS domains,
               sum(recipients) AS recipients, {P} AS processed, {s('delivered')} AS delivered, {rwe}
        FROM vk_dom WHERE mailbox_provider IS NOT NULL GROUP BY 1 ORDER BY recipients DESC, provider""", top, times=())
    out["countries"] = _inventory(con, f"""
        SELECT coalesce(country, '(unknown)') AS country, country_basis AS basis, count(*) AS domains,
               sum(recipients) AS recipients, {P} AS processed, {s('delivered')} AS delivered,
               {s('clickers')} AS clickers, {rwe}
        FROM vk_dom GROUP BY 1, 2 ORDER BY recipients DESC, country, basis""", top, times=())
    out["organisations"] = _inventory(con, f"""
        SELECT org_domain, arg_max(domain_type, (recipients, domain)) AS domain_type, count(*) AS domains,
               sum(recipients) AS recipients, {P} AS processed, {s('delivered')} AS delivered,
               {s('bounced_or_blocked')} AS bounced_or_blocked, {s('dropped')} AS dropped,
               {s('openers')} AS openers, {s('clickers')} AS clickers, {rwe},
               arg_max(country, (recipients, domain)) AS country,
               arg_max(country_basis, (recipients, domain)) AS country_basis,
               arg_max(mail_host, (recipients, domain)) AS mail_host,
               arg_max(mx_state, (recipients, domain)) AS mx_state, min(first_processed_utc) AS first_processed_utc
        FROM vk_dom WHERE NOT is_mailbox GROUP BY 1 ORDER BY recipients DESC, org_domain""", top,
        times=("first_processed_utc",))
    out["domains_sql"] = f"""
        SELECT domain, org_domain, domain_type, suffix_note, mailbox_provider, country, country_basis, tld,
               mail_host, mx_host, mx_hosts, mx_state, recipients, {e('recipients_processed')} AS recipients_processed,
               records,
               records_without_event, {e('processed')} AS processed, {e('delivered')} AS delivered,
               {e('bounced_or_blocked')} AS bounced_or_blocked, {e('dropped')} AS dropped,
               {e('deferred')} AS deferred, {e('openers')} AS openers, {e('clickers')} AS clickers,
               {e('spam_reports')} AS spam_reports,
               strftime(first_processed_utc, '%Y-%m-%dT%H:%M:%SZ') AS first_processed_utc
        FROM vk_dom ORDER BY recipients DESC, domain"""
    out["mail_hosts"] = (_inventory(con, f"""
        SELECT coalesce(mail_host, CASE WHEN mx_state = 'not in this export'
                                        THEN '(not in this export: no mx column)'
                                        ELSE '(no MX host recorded)' END) AS mail_host,
               count(*) AS domains, sum(recipients) AS recipients, {s('delivered')} AS delivered, {rwe}
        FROM vk_dom GROUP BY 1 ORDER BY recipients DESC, mail_host""", top, times=()) if has_mx else None)
    out["campaigns"] = _campaigns(con, avail, ev, top)
    P_rec = _evc(ev, "count(*) FILTER (WHERE event = 'processed')")
    rwe_rec = "count(*) FILTER (WHERE event IS NULL) AS records_without_event"
    out["languages"] = _rows(con, f"""
        SELECT l.lang, n.language, count(DISTINCT e.cid) AS campaigns, {P_rec} AS processed,
               count(DISTINCT e.email) FILTER (WHERE e.email <> '') AS recipients, {rwe_rec},
               string_agg(DISTINCT l.lang_confidence, ', ' ORDER BY l.lang_confidence) AS confidence
        FROM vk_cev e JOIN vk_clang l USING (cid) LEFT JOIN kn_lang n USING (lang)
        GROUP BY 1, 2 ORDER BY processed DESC NULLS LAST, recipients DESC, l.lang""")
    out["scripts"] = _rows(con, f"""
        SELECT l.script, count(DISTINCT e.cid) AS campaigns, {P_rec} AS processed, {rwe_rec}
        FROM vk_cev e JOIN vk_clang l USING (cid) GROUP BY 1 ORDER BY processed DESC NULLS LAST, campaigns DESC,
             l.script""")
    out["locales"] = _inventory(con, f"""
        SELECT l.lang, n.language, coalesce(d.country, '(unknown)') AS country,
               count(DISTINCT e.email) FILTER (WHERE e.email <> '') AS recipients, {P_rec} AS processed, {rwe_rec}
        FROM vk_cev e JOIN vk_clang l USING (cid) LEFT JOIN kn_lang n USING (lang)
             LEFT JOIN vk_dom d ON d.domain = e.dn
        GROUP BY 1, 2, 3 ORDER BY recipients DESC, processed DESC NULLS LAST, l.lang, country""", top, times=())
    out["campaign_link_domains_sql"] = """
        SELECT campaign_id, campaign_key, url_host AS url_domain, count(*) AS clicks,
               count(DISTINCT email) FILTER (WHERE email <> '') AS clickers,
               strftime(min(ts_utc), '%Y-%m-%dT%H:%M:%SZ') AS first_click_utc
        FROM vk_cev WHERE event = 'click' AND url_domain IS NOT NULL
        GROUP BY 1, 2, 3 ORDER BY campaign_id, clicks DESC, url_domain"""
    hourly_p = _evc(ev, "count(*) FILTER (WHERE event = 'processed')")
    out["campaign_hourly_sql"] = f"""
        SELECT campaign_id, campaign_key, strftime(date_trunc('hour', ts_utc), '%Y-%m-%dT%H:00:00Z') AS hour_utc,
               {hourly_p} AS processed, count(*) AS records,
               count(*) FILTER (WHERE event IS NULL) AS records_without_event
        FROM vk_cev WHERE ts_utc IS NOT NULL GROUP BY 1, 2, 3 ORDER BY 1, 3"""
    out["senders_also_recipients"] = con.execute(
        "SELECT count(DISTINCT addr) FROM vk_from_map WHERE is_recipient").fetchone()[0]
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
    # Only counted units: one per message, or per 'processed' record (or per record when the export has no event
    # column) where there is no message_id.
    pz = _rows(con, """
        SELECT count(*) FILTER (WHERE counted) AS units,
               count(*) FILTER (WHERE counted AND basis = 'message_id') AS units_by_message_id,
               count(*) FILTER (WHERE counted AND basis = 'processed record') AS units_by_processed_record,
               count(*) FILTER (WHERE counted AND basis = 'record') AS units_by_record,
               count(*) FILTER (WHERE counted AND p_email) AS subject_has_address,
               count(*) FILTER (WHERE counted AND p_domain) AS subject_has_recipient_domain,
               count(*) FILTER (WHERE counted AND p_org) AS subject_has_recipient_org,
               count(*) FILTER (WHERE counted AND p_mailbox) AS subject_has_recipient_mailbox,
               count(*) FILTER (WHERE counted AND p_name) AS subject_has_recipient_name,
               count(*) FILTER (WHERE counted AND (p_email OR p_domain OR p_org OR p_mailbox OR p_name))
                   AS personalised,
               count(*) FILTER (WHERE counted AND sender_in_rcpt_domain) AS sender_in_recipient_domain,
               count(*) FILTER (WHERE counted AND sender_in_rcpt_mailbox_domain)
                   AS sender_in_recipient_mailbox_domain,
               count(*) FILTER (WHERE counted AND sender_is_rcpt) AS sender_is_recipient
        FROM vk_unit""")[0]
    t["personalisation"] = pz
    if not (ev and has_email):
        t["list_quality"] = t["repeat_recipients"] = t["earliest_sends"] = None
        return t
    # Outcomes per recipient, over records from exports that have an event column only.
    t["list_quality"] = _rows(con, """
        WITH r AS (
            SELECT email, bool_or(event = 'processed') AS p, bool_or(event = 'delivered') AS d,
                   bool_or(event IN ('bounce', 'blocked')) AS b, bool_or(event = 'dropped') AS dr,
                   bool_or(event IN ('open', 'click')) AS en, bool_or(event = 'spamreport') AS sp
            FROM vk_cev WHERE email <> '' AND event IS NOT NULL GROUP BY email)
        SELECT count(*) FILTER (WHERE p) AS recipients_processed,
               count(*) FILTER (WHERE d) AS recipients_delivered,
               count(*) FILTER (WHERE b) AS recipients_bounced_or_blocked,
               count(*) FILTER (WHERE dr) AS recipients_dropped,
               count(*) FILTER (WHERE d OR b OR dr) AS recipients_with_outcome,
               count(*) FILTER (WHERE (b OR dr) AND NOT d) AS recipients_never_delivered,
               count(*) FILTER (WHERE en) AS recipients_engaged,
               count(*) FILTER (WHERE sp) AS recipients_reported_spam,
               (SELECT count(*) FROM vk_cev WHERE event IS NULL) AS records_without_event
        FROM r""")[0]
    rr = _rows(con, """
        WITH r AS (SELECT email, count(*) AS processed FROM vk_cev WHERE event = 'processed' AND email <> ''
                   GROUP BY 1)
        SELECT count(*) FILTER (WHERE processed > 1) AS recipients_sent_more_than_once,
               max(processed) AS max_sends_to_one_recipient,
               quantile_disc(processed, 0.5) AS median_sends_per_recipient
        FROM r""")[0]
    rank_sql = """
        WITH r AS (SELECT email, count(*) AS processed, count(DISTINCT cid) AS campaigns, min(ts_utc) AS first_utc,
                          min(dn) AS domain
                   FROM vk_cev WHERE event = 'processed' AND email <> '' GROUP BY 1)
        SELECT row_number() OVER (ORDER BY r.processed DESC, r.first_utc NULLS LAST, r.email) AS rank, r.domain,
               d.domain_type, r.processed, r.campaigns, strftime(r.first_utc, '%Y-%m-%dT%H:%M:%SZ') AS first_utc
        FROM r LEFT JOIN vk_dom d ON d.domain = r.domain WHERE r.processed > 1
        ORDER BY rank"""
    rr["top"] = _rows(con, f"{rank_sql} LIMIT {int(top)}")
    rr["sql"] = rank_sql
    t["repeat_recipients"] = rr
    earliest_sql = f"""
        SELECT strftime(e.ts_utc, '%Y-%m-%dT%H:%M:%SZ') AS ts_utc, e.dn AS domain, d.domain_type, e.campaign_id,
               e.campaign_key, e.originating_ip, e.evidence_id, e.ordinal, e.record_id
        FROM vk_cev e LEFT JOIN vk_dom d ON d.domain = e.dn
        WHERE e.event = 'processed' AND e.ts_utc IS NOT NULL
        ORDER BY e.ts_utc, e.evidence_id, e.ordinal LIMIT {EARLIEST}"""
    t["earliest_sends"] = _rows(con, f"SELECT * FROM ({earliest_sql}) LIMIT {int(top)}")
    t["earliest_sends_sql"] = earliest_sql
    t["earliest_sends_csv_cap"] = EARLIEST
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
