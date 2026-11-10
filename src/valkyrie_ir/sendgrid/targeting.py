"""Who was targeted: recipient domains, organizations, countries, mail hosting, campaigns, languages and trends.

Everything here is offline. Domain types, countries and mail hosting come from the dated tables in
``valkyrie_ir.knowledge`` and from values in the exports (the MX host SendGrid recorded for a delivery); there are no
DNS or web lookups. Campaigns and languages are heuristic groupings, labeled as such wherever they are shown.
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
from valkyrie_ir.sendgrid.analyze import (MBOX, RCPT_MASK, REQUEST_KEY, WITHHELD, _inventory, _iso, _na, _rows,
                                          ip_shown_sql, rep_macro)
from valkyrie_ir.sendgrid.recipients import EARLIEST

MAILBOX_TYPES = ("consumer mailbox", "ISP mailbox")
NO_SENDER = "(no sender)"
NO_SUBJECT = "(no subject)"
OWN_DOMAIN = "<rcpt-org-domain>"   # a From domain equal to each recipient's own organization domain
SEVERAL_DOMAINS = "<several domains>"   # From addresses that are recipient addresses, at more than one domain
VARIOUS = "<various From addresses>"     # a template sent from many one-off From addresses (spoofed or rotated)
ONE_OFF_UNITS = 2     # a From address used for at most this many messages with one template is a one-off sender
ONE_OFF_MIN = 3       # one-off or rotated From addresses a template needs before they are grouped as one campaign
CAMPAIGN_KEY_LENGTHS = (12, 16)   # hex digits of a campaign key; a key that collides at one length takes the next
RARE_UNITS = 2        # a template used by at most this many messages can have a word that varies (see _variable_words)
VAR_MIN = 5           # different words in one place of otherwise identical rare templates that make it a variable
VAR_SHARE = 0.05      # ... or of any templates, when none of the words holds more than this share of their messages
_PLACEHOLDER = re.compile(r"<(?:rcpt-[a-z-]+|email|recipient address)>")
_WORD = re.compile(r"<[a-z-]+>|#|[^\W_]+")
_HASHES = re.compile(r"#([-./:,_ ]*#)+")
_SPLIT = re.compile(r"(<[a-z-]+>|#|[^\W_]+)")
# A name before a Japanese, Chinese or Korean honorific (SQL literal body, RE2): one to four Han characters, two to
# eight katakana or two to four Hangul syllables, after the start of the subject, a space or punctuation.
HONORIFIC = ("(^|[\\s\\p{P}])(\\p{Han}{1,4}|[\\p{Katakana}ー]{2,8}|\\p{Hangul}{2,4})"
             "(様|さま|さん|殿|先生|君|女士|님|씨)")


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
    """vk_orgmap: the registrable (organization) domain and the registry-suffix type of every recipient and sender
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
    # joined by separators collapse, white space is normalized.
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_tnorm(s) AS
                   regexp_replace(trim(regexp_replace(regexp_replace(regexp_replace(s, '\\p{Nd}', '0', 'g'),
                                                                     '[a-z0-9]*[0-9][a-z0-9]*', '#', 'g'),
                                                      '#([-./:,_ ]*#)+', '#', 'g')), '\\s+', ' ', 'g')""")
    # A name written before a Japanese, Chinese or Korean honorific ('田中様', '王先生', '김민수님') becomes <rcpt-name>.
    con.execute(f"""CREATE OR REPLACE TEMP MACRO vk_hon(s) AS
                    regexp_replace(s, '{HONORIFIC}', '\\1<rcpt-name>\\3', 'g')""")
    # Sender local part for grouping (problem-free words are kept): digits in any script read as ASCII; a word (between
    # '.', '_', '+', '-' or other characters) that looks like an ID (8 or more hex characters, 20 or more characters,
    # or two or more digit runs) becomes '#'; the digit runs of the other words become '#' ('notify#', 'billing#').
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_lpnorm1(s) AS
                   regexp_replace(s, '(^|[^a-z0-9])([0-9a-f]{8,}|[a-z0-9]{20,}|[a-z]*[0-9]+[a-z]+[0-9][a-z0-9]*)'
                                     '($|[^a-z0-9])', '\\1#\\3', 'g')""")
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_lpnorm(s) AS
                   regexp_replace(regexp_replace(vk_lpnorm1(vk_lpnorm1(regexp_replace(s, '\\p{Nd}', '0', 'g'))),
                                                 '[0-9]+', '#', 'g'),
                                  '#([._+\\-]*#)+', '#', 'g')""")
    # Replace a recipient-specific literal in a subject (case-insensitive): as a whole word (organization names), or
    # wherever the characters around it are not ASCII letters or digits (domains, see analyze.MASK_BEFORE). NULL
    # literal: unchanged.
    con.execute(rep_macro("vk_ph_word", "lower({t})", "[a-z0-9_]", "'(?i)(^|\\W)' || regexp_escape(lit) || '($|\\W)'"))
    con.execute("CREATE OR REPLACE TEMP MACRO vk_ph_tok(s, lit, ph) AS vk_mask_tok(s, lit, ph)")
    con.execute("CREATE OR REPLACE TEMP MACRO vk_tpl(s) AS vk_tnorm(vk_hon(s))")
    # The replacements in their fixed order: recipient domain, organization label, host label, organization prefix.
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_chain(s, dom, org, host, pfx) AS
                   vk_ph_word(vk_ph_word(vk_ph_word(vk_ph_tok(s, dom, '<rcpt-domain>'), org, '<rcpt-org>'), host,
                                         '<rcpt-org>'), pfx, '<rcpt-org>')""")


def _template_counts(con) -> dict[str, int]:
    """Messages per template in vk_unit1 (counted units; every unit when none is counted)."""
    return dict(con.execute("""
        SELECT template, coalesce(nullif(count(*) FILTER (WHERE counted), 0), count(*))
        FROM vk_unit1 GROUP BY 1 ORDER BY 1""").fetchall())


def _remap(con, old: list, new: list) -> None:
    if old:
        _load(con, "vk_mwmap", [("old", "VARCHAR", old), ("new", "VARCHAR", new)])
        con.execute("UPDATE vk_unit1 SET template = m.new FROM vk_mwmap m WHERE vk_unit1.template = m.old")
        con.execute("DROP TABLE vk_mwmap")


def _masked_names(con) -> None:
    """Templates that are the same except that some words of one are <rcpt-mailbox> where the other holds a recipient
    name (privacy.Names.is_name: a short mailbox name masked only in the subjects sent to the recipient or its
    colleagues, 'hello <rcpt-mailbox>, a statement from <rcpt-mailbox>' next to 'hello <rcpt-mailbox>, a statement
    from jo'), <rcpt-mailbox> or <rcpt-name>, and that one sender used, are joined: they all take the form of the
    one used by the most messages (of two used as often, the one with more masks), for every sender (senders rotated
    per message still share one template). So a mask is never carried from a few subjects to a frequent template,
    and a word the joined template shows is one a template of its own shows anyway. An ordinary word in that place
    ('your netflix account is suspended' next to 'your <rcpt-mailbox> account is suspended', where a recipient's
    mailbox is named paypal) is not joined, so distinct lures that share a frame stay apart. Works on
    vk_unit1.template; runs before _variable_words (short names that vary) and after it (codes made '#')."""
    from valkyrie_ir.sendgrid.analyze import recipient_names
    names = recipient_names(con)
    tokens: dict[str, list] = {}

    def split(t):
        r = tokens.get(t)
        if r is None:
            r = tokens[t] = _SPLIT.split(t)
        return r
    rows = con.execute("""
        SELECT DISTINCT lp_norm, s_org, template
        FROM vk_unit1 SEMI JOIN (SELECT DISTINCT lp_norm, s_org FROM vk_unit1 WHERE contains(template, '<rcpt-mailbox>'))
             USING (lp_norm, s_org)
        ORDER BY 1, 2, 3""").fetchall()
    if not rows:
        return
    buckets: dict[tuple, list] = {}
    for lp, so, t in rows:
        buckets.setdefault((lp, so, len(split(t))), []).append(t)
    parent: dict[str, str] = {}

    def find(t):
        parent.setdefault(t, t)
        while parent[t] != t:
            parent[t] = parent[parent[t]]
            t = parent[t]
        return t
    named: dict[str, bool] = {}

    def fits(x: str) -> bool:   # what may stand where the other template has <rcpt-mailbox>
        r = named.get(x)
        if r is None:
            r = named[x] = x in (MBOX, "<rcpt-name>") or (bool(x) and x[0].isalnum() and names.is_name(x))
        return r
    for items in buckets.values():
        psets = {frozenset(i for i, x in enumerate(split(t)) if x == MBOX) for t in items}
        psets.discard(frozenset())
        if not psets:
            continue
        index: dict = {}
        for t in items:
            tk = split(t)
            for p in psets:
                index.setdefault((p, tuple(None if i in p else x for i, x in enumerate(tk))), []).append(t)
        for t in items:
            tk = split(t)
            p = frozenset(i for i, x in enumerate(tk) if x == MBOX)
            if p:
                for other in index.get((p, tuple(None if i in p else x for i, x in enumerate(tk))), ()):
                    if other != t and all(fits(split(other)[i]) for i in p):
                        parent[find(other)] = find(t)
    groups: dict[str, list] = {}
    for t in list(parent):
        groups.setdefault(find(t), []).append(t)
    groups = {k: v for k, v in groups.items() if len(v) > 1}
    if not groups:
        return
    counts = _template_counts(con)
    old, new = [], []
    for members in groups.values():
        joined = min(members, key=lambda m: (-counts.get(m, 0), -split(m).count(MBOX), m))
        old += [m for m in members if m != joined]
        new += [joined for m in members if m != joined]
    _remap(con, old, new)


def _masked_codes(con) -> None:
    """A template used by at most RARE_UNITS messages that is the same as one used more often except that it has
    <rcpt-mailbox> where the other has '#' (a random code that happens to equal a recipient's mailbox name) takes
    the other's form; '#' hides the word as well. Works on vk_unit1.template; runs after _variable_words."""
    counts = _template_counts(con)
    old, new = [], []
    for t, n in counts.items():
        if n > RARE_UNITS or MBOX not in t:
            continue
        cand = _HASHES.sub("#", "".join("#" if x == MBOX else x for x in _SPLIT.split(t)))
        if cand != t and counts.get(cand, 0) > RARE_UNITS:
            old.append(t)
            new.append(cand)
    _remap(con, old, new)


def _variable_words(con) -> None:
    """Words that vary between otherwise identical templates (random codes such as 'Document SDBEGO is ready',
    names that cannot be read from the mailbox name) become '#'. Each literal word of a template (one with at least
    three literal words) is replaced by a hole in turn; the templates that fill the same hole (the rest of the template
    the same) take '#' there
    - all of them, when VAR_MIN or more different words fill it and none of the words holds more than VAR_SHARE of
      their messages (a code drawn anew for each message: 'Invoice INV-1234-AOY overdue' at any volume);
    - else those used by at most RARE_UNITS messages, when VAR_MIN or more of them fill it.
    Distinct lures that share a frame keep their own campaigns ('Your invoice is ready', 'Your parcel is ready'): few
    words, each with many messages. Works on vk_unit1.template."""
    rows = con.execute("""SELECT template, coalesce(nullif(count(*) FILTER (WHERE counted), 0), count(*)) AS n
                          FROM vk_unit1 GROUP BY 1 ORDER BY 1""").fetchall()
    holes: dict[str, dict[str, tuple[str, int]]] = {}
    for t, n in rows:
        if not t:
            continue
        lits = [m for m in _WORD.finditer(t) if not m.group(0).startswith("<") and m.group(0) != "#"
                and not any(c.isdigit() for c in m.group(0))]
        if len(lits) < 3:
            continue
        for m in lits:
            holes.setdefault(t[:m.start()] + "\x00" + t[m.end():], {})[m.group(0)] = (t, n)
    old, new = [], []
    done = set()
    for skel, vals in holes.items():
        if len(vals) < VAR_MIN:
            continue
        counts = [n for _, n in vals.values()]
        if max(counts) <= VAR_SHARE * sum(counts):
            chosen = [t for t, _ in vals.values()]
        else:
            chosen = [t for t, n in vals.values() if n <= RARE_UNITS]
            if len(chosen) < VAR_MIN:
                continue
        repl = _HASHES.sub("#", skel.replace("\x00", "#"))
        for t in chosen:
            if t not in done:
                done.add(t)
                old.append(t)
                new.append(repl)
    if old:
        _load(con, "vk_varmap", [("old", "VARCHAR", old), ("new", "VARCHAR", new)])
        con.execute("""UPDATE vk_unit1 SET template = m.new, p_var = true FROM vk_varmap m
                       WHERE vk_unit1.template = m.old""")
        con.execute("DROP TABLE vk_varmap")


def build(con, avail: dict) -> None:
    """Create vk_dom (one row per recipient domain), vk_unit (one row per message), vk_campaign_key and vk_cev (every
    analyzed record with its campaign). Requires analyze.prepare() to have run on ``con``."""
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
                    ELSE coalesce(o.sfx_type, 'organization or other') END AS domain_type,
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

    # From values: the masked local part (shown, and normalized for grouping), the domain, the sender's organization
    # domain (as written, and masked: s_dom_shown, s_org_shown, see analyze._senders), and the local part normalized
    # for grouping (lp_norm). Sender keys and shown senders use the masked domains; comparisons use the real ones.
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_sender AS
        SELECT f.from_addr, f.addr, f.akey, f.bkey, f.lp_masked, f.sender AS fsender, f.is_recipient,
               f.lp_shown AS lp_s, x.s_dom, CASE WHEN x.s_dom = '' THEN '' ELSE coalesce(o.org_domain, x.s_dom) END AS s_org,
               CASE WHEN x.s_dom = '' THEN '' ELSE coalesce(nullif(f.dom_shown, ''), x.s_dom) END AS s_dom_shown,
               CASE WHEN x.s_dom = '' THEN ''
                    ELSE coalesce(nullif(f.org_shown, ''), o.org_domain, x.s_dom) END AS s_org_shown,
               vk_lpnorm(f.lp_low) AS lp_norm
        FROM vk_from_map f
             CROSS JOIN LATERAL (SELECT CASE WHEN contains(f.addr, '@')
                                             THEN rtrim(regexp_extract(f.addr, '@([^@]*)$', 1), '.') ELSE '' END
                                            AS s_dom) x
             LEFT JOIN vk_orgmap o ON o.dn = x.s_dom""")

    # One unit per message (SendGrid's message_id is per recipient). Without a message ID, every record is its own
    # unit so that it can be given a campaign, but only 'processed' records (or every record, when its export has no
    # event column) are counted as messages. The unit's subject and sender come from its 'processed' record when
    # there is one.
    #
    # Subject template: the subject as masked once for all its records (analyze.prepare: recipient mailbox names and
    # names, e-mail-like tokens), normalized (NFKC, case folded), and the recipient's own domain and organization name
    # replaced with placeholders. Numbers become '#'.
    # - The organization name is the label of the registrable domain ('acme-corp', also read as 'acme corp' and
    #   'acmecorp'), the host label, or the part of the label before its first '-' ('acme').
    # - A domain or organization placeholder is kept only when the replaced word differs between the messages that
    #   share the template; otherwise the word is the same for all of them (a brand such as 'Orange') and the literal
    #   is kept. The comparison is made both with and without the common or very short words ('web') replaced, so
    #   such a word neither keeps a placeholder on its own nor splits its message from the campaign.
    # - A name before a Japanese, Chinese or Korean honorific becomes <rcpt-name>.
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_unit0 AS
        WITH p AS (
            SELECT message_id AS unit, 'message_id' AS basis, subject, from_addr, email, email_domain
            FROM sg_ev WHERE message_id <> '' AND (subject <> '' OR from_addr <> '')
            QUALIFY row_number() OVER (PARTITION BY message_id
                                       ORDER BY (event = 'processed') DESC NULLS LAST, ts_utc NULLS LAST,
                                                record_id) = 1
            UNION ALL
            SELECT 'row:' || evidence_id || ':' || ordinal,
                   CASE WHEN event IS NULL THEN 'record' WHEN event = 'processed' THEN 'processed record'
                        ELSE 'other record' END, subject, from_addr, email, email_domain
            FROM sg_ev WHERE coalesce(message_id, '') = '' AND (subject <> '' OR from_addr <> '')),
        a AS (
            SELECT p.unit, p.basis, p.basis <> 'other record' AS counted, p.email,
                   coalesce(p.subject, '') AS subject, coalesce(p.from_addr, '') AS from_addr,
                   coalesce(s.addr, '') AS addr, coalesce(s.bkey, '') AS bkey, coalesce(s.fsender, '') AS fsender,
                   coalesce(s.is_recipient, false) AS addr_is_rcpt, coalesce(s.lp_s, '') AS lp_s,
                   coalesce(s.s_dom, '') AS s_dom, coalesce(s.s_org, '') AS s_org, coalesce(s.lp_norm, '') AS lp_norm,
                   coalesce(s.s_dom_shown, '') AS s_dom_shown, coalesce(s.s_org_shown, '') AS s_org_shown,
                   coalesce(s.lp_masked, false) AS lp_masked, coalesce(r.bkey, '') AS email_key,
                   d.dn, d.org_domain AS r_org, coalesce(d.is_mailbox, false) AS r_mailbox, d.org_label,
                   split_part(d.dn, '.', 1) AS host_label,
                   CASE WHEN strpos(d.org_label, '-') > 0 THEN split_part(d.org_label, '-', 1) END AS org_prefix,
                   coalesce(v.redacted, '') AS shown0, coalesce(v.redacted_lower, '') AS s0,
                   coalesce(o.own_m, false) AND coalesce(v.all_own, false) AS p_mbox0,
                   coalesce(o.own_n, false) AND coalesce(v.all_own, false) AS p_name0
            FROM p LEFT JOIN vk_dom d ON d.domain = coalesce(nullif(rtrim(p.email_domain, '.'), ''), p.email_domain)
                   LEFT JOIN vk_sender s ON s.from_addr = p.from_addr
                   LEFT JOIN vk_subject v ON v.subject = p.subject
                   LEFT JOIN vk_rcpt_norm r ON r.email = p.email
                   LEFT JOIN vk_subject_own o ON o.subject = p.subject AND o.rid = r.rid),
        b0 AS (
            SELECT a.*,
                   CASE WHEN length(dn) >= 4 AND contains(s0, dn) THEN dn END AS c_dom,
                   CASE WHEN length(org_label) < 2 OR NOT regexp_full_match(org_label, '[a-z0-9-]+') THEN NULL
                        WHEN contains(s0, org_label) THEN org_label
                        WHEN strpos(org_label, '-') > 0 AND contains(s0, replace(org_label, '-', ' '))
                        THEN replace(org_label, '-', ' ')
                        WHEN strpos(org_label, '-') > 0 AND contains(s0, replace(org_label, '-', ''))
                        THEN replace(org_label, '-', '') END AS x_org,
                   CASE WHEN host_label <> org_label AND length(host_label) >= 2 AND contains(s0, host_label)
                             AND regexp_full_match(host_label, '[a-z0-9-]+') THEN host_label END AS x_host,
                   CASE WHEN length(org_prefix) >= 3 AND contains(s0, org_prefix)
                             AND regexp_full_match(org_prefix, '[a-z0-9]+') THEN org_prefix END AS x_pfx
            FROM a),
        -- c_*: candidates that are not common words (and long enough); cc_*: the others ('weak').
        b AS (
            SELECT b0.*,
                   CASE WHEN w1.w IS NULL THEN x_org END AS c_org, CASE WHEN w1.w IS NOT NULL THEN x_org END AS cc_org,
                   CASE WHEN w2.w IS NULL THEN x_host END AS c_host,
                   CASE WHEN w2.w IS NOT NULL THEN x_host END AS cc_host,
                   CASE WHEN w3.w IS NULL AND length(x_pfx) >= 4 THEN x_pfx END AS c_pfx,
                   CASE WHEN w3.w IS NOT NULL OR length(x_pfx) < 4 THEN x_pfx END AS cc_pfx
            FROM b0 LEFT JOIN vk_common w1 ON w1.w = b0.x_org LEFT JOIN vk_common w2 ON w2.w = b0.x_host
                    LEFT JOIN vk_common w3 ON w3.w = b0.x_pfx),
        c1 AS (SELECT b.*, vk_ph_tok(s0, c_dom, '<rcpt-domain>') AS s1 FROM b),
        c2 AS (SELECT c1.*, vk_ph_word(s1, c_org, '<rcpt-org>') AS s2 FROM c1),
        c3 AS (SELECT c2.*, vk_ph_word(s2, c_host, '<rcpt-org>') AS s3 FROM c2),
        c4 AS (SELECT c3.*, vk_ph_word(s3, c_pfx, '<rcpt-org>') AS s4 FROM c3),
        f AS (
            SELECT c4.*, s1 <> s0 AS f_dom, s4 <> s1 AS f_org,
                   CASE WHEN s1 <> s0 THEN c_dom END AS l_dom,
                   CASE WHEN s4 <> s1 THEN concat_ws('|', CASE WHEN s2 <> s1 THEN c_org END,
                                                     CASE WHEN s3 <> s2 THEN c_host END,
                                                     CASE WHEN s4 <> s3 THEN c_pfx END) END AS l_org,
                   CASE WHEN s0 = '' THEN '' WHEN s4 <> s0 THEN vk_tpl(s4) ELSE vk_tpl(s0) END AS pt,
                   nullif(concat_ws('|', coalesce(c_org, cc_org), coalesce(c_host, cc_host), coalesce(c_pfx, cc_pfx)),
                          '') AS la_org
            FROM c4),
        f2 AS (
            -- pt_all: the template with every candidate replaced, the weak ones too.
            SELECT f.*,
                   CASE WHEN coalesce(cc_org, cc_host, cc_pfx) IS NULL THEN pt
                        ELSE vk_tpl(vk_chain(s0, c_dom, coalesce(c_org, cc_org), coalesce(c_host, cc_host),
                                             coalesce(c_pfx, cc_pfx))) END AS pt_all
            FROM f),
        pv AS (
            SELECT pt, coalesce(min(l_dom) <> max(l_dom), false) AS var_dom,
                   coalesce(min(l_org) <> max(l_org), false) AS var_org
            FROM f2 WHERE f_dom OR f_org GROUP BY pt),
        pva AS (
            SELECT pt_all, coalesce(min(c_dom) <> max(c_dom), false) AS var_dom_a,
                   coalesce(min(la_org) <> max(la_org), false) AS var_org_a
            FROM f2 WHERE coalesce(c_dom, la_org) IS NOT NULL GROUP BY pt_all),
        g0 AS (
            SELECT f2.*,
                   f_dom AND (coalesce(pv.var_dom, false) OR coalesce(pva.var_dom_a, false)) AS k_dom,
                   f_org AND (coalesce(pv.var_org, false) OR coalesce(pva.var_org_a, false)) AS k_org,
                   coalesce(cc_org, cc_host, cc_pfx) IS NOT NULL AND coalesce(pva.var_org_a, false) AS kw_org
            FROM f2 LEFT JOIN pv USING (pt) LEFT JOIN pva USING (pt_all))
        SELECT g0.*, CASE WHEN k_dom THEN c_dom END AS ko_dom,
               CASE WHEN k_org AND s2 <> s1 THEN c_org WHEN kw_org THEN cc_org END AS ko_org,
               CASE WHEN k_org AND s3 <> s2 THEN c_host WHEN kw_org THEN cc_host END AS ko_host,
               CASE WHEN k_org AND s4 <> s3 THEN c_pfx WHEN kw_org THEN cc_pfx END AS ko_pfx,
               vk_hon(s0) <> s0 AS p_hon
        FROM g0""")
    # The template of each message (with the weak organization words replaced too when another message's template
    # is that), its example subject (the masked subject with the same replacements) and what it was personalized
    # with.
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_unit1 AS
        WITH t AS (
            SELECT u.*,
                   CASE WHEN trim(subject) = '' THEN {_lit(NO_SUBJECT)}
                        WHEN f_dom = k_dom AND f_org = k_org AND NOT kw_org THEN pt
                        ELSE vk_tpl(vk_chain(s0, ko_dom, ko_org, ko_host, ko_pfx)) END AS t1,
                   CASE WHEN trim(subject) <> '' AND coalesce(cc_org, cc_host, cc_pfx) IS NOT NULL
                        THEN vk_tpl(vk_chain(s0, ko_dom, coalesce(ko_org, cc_org), coalesce(ko_host, cc_host),
                                             coalesce(ko_pfx, cc_pfx))) END AS t_alt
            FROM vk_unit0 u),
        kt AS (SELECT DISTINCT t1 FROM t WHERE k_dom OR k_org OR kw_org),
        h AS (
            SELECT t.*, coalesce(t.t_alt <> t.t1 AND kt.t1 IS NOT NULL, false) AS use_alt
            FROM t LEFT JOIN kt ON kt.t1 = t.t_alt),
        h2 AS (
            SELECT h.*, CASE WHEN use_alt THEN t_alt ELSE t1 END AS template,
                   CASE WHEN use_alt THEN vk_chain(shown0, ko_dom, coalesce(ko_org, cc_org),
                                                   coalesce(ko_host, cc_host), coalesce(ko_pfx, cc_pfx))
                        WHEN k_dom OR k_org OR kw_org THEN vk_chain(shown0, ko_dom, ko_org, ko_host, ko_pfx)
                        ELSE shown0 END AS subject_shown,
                   k_dom AS p_dom,
                   k_org OR kw_org OR (use_alt AND coalesce(cc_org, cc_host, cc_pfx) IS NOT NULL) AS p_org,
                   p_mbox0 AS p_mbox, p_name0 OR p_hon AS p_name
            FROM h),
        -- A template without <rcpt-name>, from a sender that also sent a template with <rcpt-name> placeholders,
        -- joins that template when it matches it with one word (or <rcpt-mailbox>) in place of each <rcpt-name>, the
        -- rest (other placeholders included) being the same, and matches no other such template of the sender:
        -- 'dear kenji chen, ...' to kchen@..., or '<rcpt-mailbox>, your parcel ...' to info@..., whose mailbox
        -- names do not spell the name.
        nt AS (
            SELECT DISTINCT lp_norm, s_org, template,
                   string_split(template, '<rcpt-name>')[1] AS t_pre, string_split(template, '<rcpt-name>')[-1] AS t_suf,
                   '^' || replace(regexp_escape(template), regexp_escape('<rcpt-name>'),
                                  '(?:[^\\s<>]+|<rcpt-mailbox>)') || '$' AS t_re
            FROM h2 WHERE strpos(template, '<rcpt-name>') > 0),
        hn AS (
            SELECT h2.unit, min(nt.template) AS n_template, count(*) AS n_match
            FROM h2 JOIN nt ON nt.lp_norm = h2.lp_norm AND nt.s_org = h2.s_org
            WHERE strpos(h2.template, '<rcpt-name>') = 0
                  AND starts_with(h2.template, nt.t_pre) AND ends_with(h2.template, nt.t_suf)
                  AND regexp_full_match(h2.template, nt.t_re)
            GROUP BY 1)
        SELECT h2.* REPLACE (CASE WHEN hn.n_match = 1 THEN hn.n_template ELSE h2.template END AS template),
               false AS p_var
        FROM h2 LEFT JOIN hn USING (unit)""")
    con.execute("DROP TABLE vk_unit0")
    _masked_names(con)
    _variable_words(con)
    _masked_names(con)
    _masked_codes(con)
    # Sender key: the From address with numbers and ID-like parts of the local part as '#' and subdomains folded into
    # the registrable domain; the local part masked as a text (recipient names become <rcpt-mailbox> or <rcpt-name>).
    # A template sent from several From addresses that are each one-off (at most ONE_OFF_UNITS messages with it), or
    # from ONE_OFF_MIN or more addresses none of which sent more than a third of its messages (or, at one
    # organization domain, most of them: rotated senders), is one campaign from '<various From addresses>@domain'
    # ('@<several domains>' across domains) when those senders do not already share one key. A From address that is a
    # recipient address joins it only when it is a one-off itself. A template sent from recipient addresses in each
    # recipient's own organization (a colleague's address) at two or more organizations, and from no recipient address
    # outside the recipient's organization, is one campaign from '<recipient address>@<rcpt-org-domain>', whether or
    # not some of those addresses share a local part; with such senders outside too, all of them take the
    # '<recipient address>@domain' keys.
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_unit AS
        WITH k AS (
            SELECT u.*, u.addr <> '' AND NOT u.addr_is_rcpt AND u.lp_masked AS lp_rcpt, lp_norm AS lp_key,
                   lp_norm || CASE WHEN s_org <> '' THEN '@' || s_org_shown ELSE '' END AS fixed0,
                   addr <> '' AND s_org <> '' AND r_org IS NOT NULL AND s_org = r_org AS in_rcpt,
                   bkey <> '' AND bkey = email_key AS self
            FROM vk_unit1 u),
        -- per template: sent from recipient addresses in the recipient's own organization at several organizations
        -- (rin_multi), and from a recipient address outside the recipient's organization (out_rcpt)
        gri AS (
            SELECT template, count(DISTINCT s_org) FILTER (WHERE in_rcpt AND addr_is_rcpt) > 1 AS rin_multi,
                   bool_or(addr_is_rcpt AND NOT in_rcpt) AS out_rcpt
            FROM k WHERE addr <> '' GROUP BY 1),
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
        k2 AS (
            SELECT k.*, ga.addr_units, gf.has_out, gf.all_self, gf.rcpt_fixed, gl.rcpt_lp,
                   CASE WHEN k.addr_is_rcpt
                        THEN (coalesce(gl.multi_org, false) OR (k.in_rcpt AND coalesce(gri.rin_multi, false)))
                             AND NOT coalesce(gri.out_rcpt, false)
                        ELSE coalesce(gl.multi_org, false) END AS own_org
            FROM k LEFT JOIN gf ON gf.fixed0 = k.fixed0 AND gf.template = k.template
                   LEFT JOIN gl ON gl.lp_key = k.lp_key AND gl.template = k.template
                   LEFT JOIN gri ON gri.template = k.template
                   LEFT JOIN ga ON ga.addr = k.addr AND ga.template = k.template),
        z0 AS (
            SELECT k2.* EXCLUDE (has_out, all_self, rcpt_fixed, rcpt_lp, own_org),
                   CASE WHEN addr = '' THEN 'no address' WHEN has_out THEN 'address'
                        WHEN all_self THEN 'own address'
                        WHEN own_org THEN 'own organization domain' ELSE 'address' END AS key_kind,
                   addr <> '' AND (has_out OR NOT own_org) AND NOT all_self AND rcpt_fixed AS masked_fixed,
                   CASE WHEN addr = '' THEN CASE WHEN trim(from_addr) = '' THEN {_lit(NO_SENDER)} ELSE fsender END
                        WHEN has_out THEN (CASE WHEN rcpt_fixed THEN {_lit(RCPT_MASK)} ELSE lp_key END)
                                          || CASE WHEN s_org <> '' THEN '@' || s_org_shown ELSE '' END
                        WHEN all_self THEN {_lit(WITHHELD)}
                        WHEN own_org THEN (CASE WHEN rcpt_lp OR addr_is_rcpt THEN {_lit(RCPT_MASK)} ELSE lp_key END)
                                          || '@' || {_lit(OWN_DOMAIN)}
                        ELSE (CASE WHEN rcpt_fixed THEN {_lit(RCPT_MASK)} ELSE lp_key END)
                             || CASE WHEN s_org <> '' THEN '@' || s_org_shown ELSE '' END END AS key0
            FROM k2),
        -- One-off senders: a From address used for at most ONE_OFF_UNITS messages with this template.
        z1 AS (
            SELECT z0.*, key_kind = 'address' AND addr_units <= {ONE_OFF_UNITS} AS one_off FROM z0),
        -- Rotated senders: ONE_OFF_MIN or more From addresses at one organization domain with this template, none of
        -- which sent most of its messages, or ONE_OFF_MIN or more addresses at any domains, each with at most a third
        -- of them (From addresses that are recipient addresses are left out).
        gr AS (
            SELECT s_org, template, count(DISTINCT addr) >= {ONE_OFF_MIN}
                       AND 2 * max(addr_units) <= coalesce(nullif(count(*) FILTER (WHERE counted), 0), count(*))
                       AS rotated
            FROM z1 WHERE key_kind = 'address' AND NOT masked_fixed AND s_org <> '' GROUP BY 1, 2),
        gt AS (
            SELECT template, count(DISTINCT addr) AS t_addrs,
                   coalesce(nullif(count(*) FILTER (WHERE counted), 0), count(*)) AS t_units
            FROM z1 WHERE key_kind = 'address' AND NOT masked_fixed GROUP BY 1),
        z AS (
            SELECT z1.*, (one_off OR (NOT masked_fixed AND (coalesce(gr.rotated, false)
                                                            OR (gt.t_addrs >= {ONE_OFF_MIN}
                                                                AND {ONE_OFF_MIN} * addr_units <= gt.t_units))))
                             AS various_cand
            FROM z1 LEFT JOIN gr ON gr.s_org = z1.s_org AND gr.template = z1.template AND z1.key_kind = 'address'
                    LEFT JOIN gt ON gt.template = z1.template AND z1.key_kind = 'address'),
        -- From addresses taken from the recipient list (masked) at several domains, with one template: one campaign.
        -- Candidates of a template from ONE_OFF_MIN or more From addresses that are not recipient addresses and do
        -- not share one key: one campaign, which one-off recipient addresses join.
        gm AS (SELECT template, count(DISTINCT s_org) FILTER (WHERE masked_fixed) > 1 AS several,
                      count(DISTINCT addr) FILTER (WHERE various_cand AND NOT masked_fixed) >= {ONE_OFF_MIN}
                          AND count(DISTINCT fixed0) FILTER (WHERE various_cand) > 1 AS various,
                      count(DISTINCT s_org) FILTER (WHERE various_cand) > 1 AS various_several
               FROM z WHERE masked_fixed OR various_cand GROUP BY 1)
        SELECT z.unit, z.basis, z.counted, z.email, z.template, z.subject_shown,
               CASE WHEN coalesce(gm.various, false) AND z.various_cand
                    THEN {_lit(VARIOUS)} || CASE WHEN gm.various_several THEN {_lit('@' + SEVERAL_DOMAINS)}
                                                 WHEN z.s_org <> '' THEN '@' || z.s_org_shown ELSE '' END
                    WHEN z.masked_fixed AND gm.several THEN {_lit(RCPT_MASK + '@' + SEVERAL_DOMAINS)}
                    ELSE z.key0 END AS sender_key,
               z.key_kind,
               strpos(z.s0, '<email>') > 0 AS p_email, z.p_dom AS p_domain, z.p_org, z.p_mbox AS p_mailbox, z.p_name,
               z.p_var, z.in_rcpt AND NOT z.r_mailbox AND NOT z.self AS sender_in_rcpt_domain,
               z.self AS sender_is_rcpt, z.in_rcpt AND z.r_mailbox AND NOT z.self AS sender_in_rcpt_mailbox_domain,
               z.addr, z.lp_s, z.lp_norm, z.s_dom, z.s_org, z.s_dom_shown, z.s_org_shown, z.addr_is_rcpt, z.lp_rcpt
        FROM z LEFT JOIN gm ON gm.template = z.template""")
    con.execute("DROP TABLE vk_unit1")
    # vk_rcpt_unit(email, unit): the counted units per recipient, for the repeat messages. vk_unit holds the messages
    # that have a subject or a From (what a campaign is grouped by); a message without either, such as one only Event
    # Webhook batches hold, is a message all the same and is added here, by the same rule: one unit per message ID,
    # and without one per 'processed' record, or per record of an export without an event column.
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_rcpt_unit AS
        SELECT email, unit FROM vk_unit WHERE counted AND email <> ''
        UNION ALL
        SELECT email, unit FROM (
            SELECT message_id AS unit, email FROM sg_ev WHERE message_id <> ''
            QUALIFY row_number() OVER (PARTITION BY message_id
                                       ORDER BY (event = 'processed') DESC NULLS LAST, ts_utc NULLS LAST,
                                                record_id) = 1
            UNION ALL
            SELECT 'row:' || evidence_id || ':' || ordinal, email FROM sg_ev
            WHERE coalesce(message_id, '') = '' AND (event IS NULL OR event = 'processed')) x
        WHERE email <> '' AND unit NOT IN (SELECT unit FROM vk_unit)""")
    # Every message whose From address is a recipient address of the case must have a masked sender key (it is shown
    # and hashed into the campaign key); one whose local part holds a recipient name must have it masked there too.
    leaked = con.execute(f"""SELECT count(*) FROM vk_unit
                             WHERE (addr_is_rcpt AND NOT starts_with(sender_key, '<'))
                                OR (lp_rcpt AND NOT starts_with(sender_key, '<') AND NOT contains(sender_key, '<rcpt-'))
                          """).fetchone()[0]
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
             LEFT JOIN vk_click k ON k.url_domain = e.url_domain""")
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
        raise RuntimeError(f"internal check failed: {n_ev:,} analyzed records but {n_cev:,} assigned to campaigns")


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
        if distinct_email and not has("email"):
            return "CAST(NULL AS BIGINT)"
        return _evc(ev, f"count(DISTINCT email) FILTER (WHERE email <> '' AND {cond})" if distinct_email
                    else f"count(*) FILTER (WHERE {cond})")
    em = has("email")
    mask, own, several, various = _lit(RCPT_MASK), _lit(OWN_DOMAIN), _lit("@" + SEVERAL_DOMAINS), _lit(VARIOUS)
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_campaign AS
        WITH c AS (
            SELECT cid, campaign_id, sender_key, template, any_value(template_key) AS template_key,
                   any_value(campaign_key) AS campaign_key, {P} AS processed, count(*) AS records,
                   count(*) FILTER (WHERE event IS NULL) AS records_without_event,
                   {col("count(DISTINCT email) FILTER (WHERE email <> '')", "email")} AS recipients,
                   {col("count(DISTINCT dn)", "email")} AS recipient_domains,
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
        pz AS (SELECT cid, count(*) FILTER (WHERE counted) AS units, count(*) AS n_all,
                      count(*) FILTER (WHERE counted AND basis <> 'message_id') AS units_without_message_id,
                      count(*) FILTER (WHERE counted AND (p_email OR p_domain OR p_org OR p_mailbox OR p_name))
                          AS personalized,
                      count(*) FILTER (WHERE counted AND sender_in_rcpt_domain) AS sender_in_rcpt_domain,
                      count(DISTINCT addr) FILTER (WHERE addr <> '') AS from_addresses,
                      count(DISTINCT addr) FILTER (WHERE addr_is_rcpt) AS rcpt_from_addresses,
                      count(DISTINCT lp_s) FILTER (WHERE addr <> '') AS n_local,
                      min(lp_s) FILTER (WHERE addr <> '') AS a_local,
                      count(DISTINCT s_dom) FILTER (WHERE s_dom <> '') AS n_sdom,
                      min(s_dom_shown) FILTER (WHERE s_dom <> '') AS a_sdom,
                      min(s_org_shown) FILTER (WHERE s_org <> '') AS a_sorg,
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
                                   WHEN pz.n_local = 1 THEN pz.a_local
                                   ELSE coalesce(nullif(regexp_extract(c.sender_key, '^(.*)@[^@]*$', 1), ''),
                                                 c.sender_key) END)
                             || CASE WHEN pz.key_kind = 'own organization domain' THEN '@' || {own}
                                     WHEN pz.n_sdom = 1 THEN '@' || pz.a_sdom
                                     WHEN pz.n_sdom > 1 THEN '@' || pz.a_sorg ELSE '' END END AS sender,
                   concat_ws('; ',
                       CASE WHEN pz.key_kind = 'own address' THEN 'From was each recipient''s own address' END,
                       CASE WHEN pz.key_kind = 'own organization domain'
                            THEN 'From domain was each recipient''s own organization domain' END,
                       CASE WHEN starts_with(c.sender_key, {mask})
                            THEN 'also a recipient address in this case, listed in the restricted export' END,
                       CASE WHEN regexp_matches(c.sender_key, '<rcpt-(mailbox|name)>')
                            THEN 'recipient names in the From address masked' END,
                       CASE WHEN starts_with(c.sender_key, {various})
                            THEN 'various senders: ' || pz.from_addresses || ' From addresses, none used for more than '
                                 || pa.max_addr_units || ' of the '
                                 || CASE WHEN pz.units > 0 THEN pz.units || ' messages'
                                         ELSE pz.n_all || ' records' END || ' with this subject'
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
               {ip_shown_sql('ip.originating_ip')} AS top_originating_ip,
               ex1.subject_shown AS example_subject,
               coalesce(nv.subject_variants, 0) AS subject_variants,
               -- messages: NULL when none of the campaign's records can be counted as one (no message_id, and
               -- not a 'processed' record or a record from an export without an event column)
               CASE WHEN pz.units > 0 THEN pz.units END AS units,
               CASE WHEN pz.units > 0 THEN pz.units_without_message_id END AS units_without_message_id,
               CASE WHEN pz.units > 0 AND {em} THEN pz.personalized END AS personalized_units,
               CASE WHEN pz.units > 0 AND {em} THEN pz.sender_in_rcpt_domain END AS sender_in_rcpt_domain_units,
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
               c.template_ids, c.units, c.units_without_message_id, c.personalized_units,
               c.sender_in_rcpt_domain_units, c.processed_per_minute, c.first_processed_utc, c.last_processed_utc,
               c.first_utc, c.last_utc, c.template_key
        FROM vk_campaign c JOIN vk_clang l USING (cid) LEFT JOIN kn_lang n USING (lang)
        ORDER BY c.cid"""
    by_volume = sql.replace("ORDER BY c.cid", "ORDER BY c.processed DESC NULLS LAST, c.records DESC, c.cid")
    na = _na(avail, request_keys=("message_id", "recv_message_id"), originating_ips="originating_ip",
             top_originating_ip="originating_ip", link_domains="url", template_ids="template_id",
             **{c: "email" for c in ("recipients", "recipient_domains", "personalized_units",
                                     "sender_in_rcpt_domain_units")},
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
    out["organizations"] = _inventory(con, f"""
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
    # Recipients per language or locale: NULL (n/a) when no export has an email column.
    R_rec = "count(DISTINCT e.email) FILTER (WHERE e.email <> '')" if has_email else "NULL"
    na_r = {} if has_email else {"recipients": "no email column in the exports"}
    out["not_evaluable_columns"] = {"languages": na_r, "locales": na_r}
    out["languages"] = _rows(con, f"""
        SELECT l.lang, n.language, count(DISTINCT e.cid) AS campaigns, {P_rec} AS processed,
               {R_rec} AS recipients, {rwe_rec},
               string_agg(DISTINCT l.lang_confidence, ', ' ORDER BY l.lang_confidence) AS confidence
        FROM vk_cev e JOIN vk_clang l USING (cid) LEFT JOIN kn_lang n USING (lang)
        GROUP BY 1, 2 ORDER BY processed DESC NULLS LAST, recipients DESC NULLS LAST, l.lang""")
    out["scripts"] = _rows(con, f"""
        SELECT l.script, count(DISTINCT e.cid) AS campaigns, {P_rec} AS processed, {rwe_rec}
        FROM vk_cev e JOIN vk_clang l USING (cid) GROUP BY 1 ORDER BY processed DESC NULLS LAST, campaigns DESC,
             l.script""")
    out["locales"] = _inventory(con, f"""
        SELECT l.lang, n.language, coalesce(d.country, '(unknown)') AS country,
               {R_rec} AS recipients, {P_rec} AS processed, {rwe_rec}
        FROM vk_cev e JOIN vk_clang l USING (cid) LEFT JOIN kn_lang n USING (lang)
             LEFT JOIN vk_dom d ON d.domain = e.dn
        GROUP BY 1, 2, 3 ORDER BY recipients DESC NULLS LAST, processed DESC NULLS LAST, l.lang, country""", top,
        times=(), na=na_r)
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
                          "organization_recipients": tot - mailbox}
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
                   AS personalized,
               count(*) FILTER (WHERE counted AND sender_in_rcpt_domain) AS sender_in_recipient_domain,
               count(*) FILTER (WHERE counted AND sender_in_rcpt_mailbox_domain)
                   AS sender_in_recipient_mailbox_domain,
               count(*) FILTER (WHERE counted AND sender_is_rcpt) AS sender_is_recipient
        FROM vk_unit""")[0]
    t["personalization"] = pz
    if not has_email:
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
        FROM r""")[0] if ev else None
    # Messages per recipient: counted units (one per message ID; per 'processed' record without one; per record
    # where an export has neither column), so exports without an event column count too.
    rr = _rows(con, """
        WITH r AS (SELECT email, count(*) AS messages FROM vk_rcpt_unit GROUP BY 1)
        SELECT count(*) FILTER (WHERE messages > 1) AS recipients_sent_more_than_once,
               max(messages) AS max_sends_to_one_recipient,
               quantile_disc(messages, 0.5) AS median_sends_per_recipient
        FROM r""")[0]
    rank_sql = """
        WITH u AS (SELECT email, count(*) AS messages FROM vk_rcpt_unit GROUP BY 1),
        c AS (SELECT email, count(DISTINCT cid) AS campaigns, min(ts_utc) FILTER (WHERE event = 'processed') AS fp,
                     min(ts_utc) AS fa, min(dn) AS domain, count(*) FILTER (WHERE event IS NULL) AS records_without_event
              FROM vk_cev WHERE email <> '' GROUP BY 1)
        SELECT row_number() OVER (ORDER BY u.messages DESC, coalesce(c.fp, c.fa) NULLS LAST, u.email) AS rank,
               c.domain, d.domain_type, u.messages, c.campaigns,
               strftime(c.fp, '%Y-%m-%dT%H:%M:%SZ') AS first_send_utc,
               strftime(c.fa, '%Y-%m-%dT%H:%M:%SZ') AS first_record_utc, c.records_without_event
        FROM u JOIN c USING (email) LEFT JOIN vk_dom d ON d.domain = c.domain WHERE u.messages > 1
        ORDER BY rank"""
    rr["top"] = _rows(con, f"{rank_sql} LIMIT {int(top)}")
    rr["sql"] = rank_sql
    rr["counted_per_record"] = pz["units_by_record"]
    t["repeat_recipients"] = rr
    if not ev:
        t["earliest_sends"] = None
        return t
    earliest_sql = f"""
        SELECT strftime(e.ts_utc, '%Y-%m-%dT%H:%M:%SZ') AS ts_utc, e.dn AS domain, d.domain_type, e.campaign_id,
               e.campaign_key, {ip_shown_sql('e.originating_ip')} AS originating_ip, e.evidence_id, e.ordinal,
               e.record_id
        FROM vk_cev e LEFT JOIN vk_dom d ON d.domain = e.dn
        WHERE e.event = 'processed' AND e.ts_utc IS NOT NULL
        ORDER BY e.ts_utc, e.record_id LIMIT {EARLIEST}"""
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
                   f"{c['organization_recipients'] / c['recipients']:.0%} at organization or other domains.")
    return out


def iso(v):
    return _iso(v)
