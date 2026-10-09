"""Deterministic SendGrid analyses over the case store (no LLM involved).

Everything here reads the store and the manifest; nothing is inferred beyond what the rows show. Where a question
cannot be answered from the evidence the result says so explicitly ("not evaluable", "not in this export", ``None``
in the JSON), never as an empty list or a zero. Every ORDER BY ends in a unique key, so re-running on the same store
gives the same output.

Timestamps before 2009 or two days or more after the file's intake are implausible for a SendGrid export (the
manifest's ts_plausible_range, when the intake recorded one). An intake may have stored them without a time and
counted them (ts_implausible); if they are in the store they are read as "no usable time" here. Either way they never
set a span, an edge or the bounds of a generated series, and the ones in the store are listed with their record
numbers.
"""

import ipaddress
import json
import re
import unicodedata
from datetime import datetime, timedelta, timezone

from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.sendgrid.schema import ACTIVITY_CSV_CAP, ALIASES

POP_FIELDS = ("api_key_id", "credential_id", "originating_ip", "outbound_ip", "message_id", "recv_message_id",
              "email", "from_addr", "subject")
MAX_SERIES_SPAN = timedelta(days=400)   # longest span the hourly and minute series are zero-filled over
HOURLY_SHOWN = 168                      # hours in the Markdown and JSON; a longer series is shown per day there
DAILY_SHOWN = 400                       # days in the Markdown and JSON (all of them are in daily.csv)
OUTLIERS_SHOWN = 25                     # implausible timestamps listed per export (all of them are in a CSV)
PLAUSIBLE_FROM = datetime(2009, 1, 1)
PLAUSIBLE_AFTER_INTAKE = timedelta(days=2)
REQUEST_KEY = "coalesce(nullif(recv_message_id, ''), msg_root)"
# An e-mail-like token: '@', full-width '＠', small '﹫' or a percent-encoded '%40'. SQL literal body ('' is one quote).
EMAIL_TOKEN = "[^\\s<>()\\[\\]\"'',;:]*(?:[@＠﹫]|%40)[^\\s<>()\\[\\]\"'',;:]+"
# An address written out to get past filters: 'name (at) domain.tld', 'name [at] domain [dot] tld', 'name&#64;domain'.
OBFUSCATED_EMAIL = ("(?i)[a-z0-9._%+-]+\\s*(?:[\\(\\[\\{]\\s*at\\s*[\\)\\]\\}]|&#0*64;|&#x0*40;)\\s*[a-z0-9-]+"
                    "(?:\\s*(?:\\.|[\\(\\[\\{]\\s*dot\\s*[\\)\\]\\}])\\s*[a-z0-9-]+)+")
# The ways of writing '@' that are read as '@' when an address is normalised (SQL literal body).
AT_FORMS = "(?i)\\s*(?:[\\(\\[\\{]\\s*at\\s*[\\)\\]\\}]|&#0*64;|&#x0*40;)\\s*"
# A recipient address written with spaces around '@' or as 'name at domain.tld' (Python). Such text is replaced with
# <email> only when it reads as a recipient address of the case, since 'at' is also an ordinary word.
SPACED_EMAIL = re.compile(r"(?i)(?<![a-z0-9._%+\-])([a-z0-9._%+\-]+)(?:\s*[@＠﹫]\s*|\s+at\s+)"
                          r"([a-z0-9\-]+(?:\.[a-z0-9\-]+)+)")
WITHHELD = "<withheld: same address as the recipient>"
# The local part of a From address that is also a recipient address in the case: shown as '<recipient address>@domain'.
RCPT_MASK = "<recipient address>"
# A recipient mailbox name (or domain) in text: matched wherever the characters on either side are not ASCII letters
# or digits, so '_', '-', '+', '.' and any other character count as boundaries ('Scan_anna.k_1.pdf'). A word that
# merely equals a mailbox name is masked too. Groups 1 and 2 are kept (SQL literal bodies).
MASK_BEFORE = "(^|[^a-z0-9])"
MASK_AFTER = "($|[^a-z0-9])"
MBOX = "<rcpt-mailbox>"
# Tokens a recipient mailbox name is looked up by: runs of ASCII letters and digits, and runs of other characters.
NAME_TOKENS = "[a-z0-9]+|[^\\x00-\\x7f\\s]+"
# A domain written in text, in any script (labels of letters, digits and '-', separated by full stops of any width).
DOMAIN_IN_TEXT = "[\\p{L}\\p{N}][\\p{L}\\p{N}-]*(?:[.。．｡][\\p{L}\\p{N}-]+)+"
NO_DOMAIN = "(no domain)"
# Fields compared when exports with different column layouts are de-duplicated (plus the time, to the second).
DEDUP_FIELDS = ("event", "message_id", "email", "recv_message_id", "api_key_id", "credential_id", "from_addr",
                "subject", "originating_ip", "outbound_ip", "outbound_ip_type", "reason", "url", "mx", "attempt",
                "asm_group_id", "template_id", "category", "subuser", "user_agent")
DEDUP_REQUIRED = ("ts", "event", "message_id", "email")
HOURLY_METRICS = (("processed", "event = 'processed'"), ("delivered", "event = 'delivered'"),
                  ("bounced_or_blocked", "event IN ('bounce', 'blocked')"), ("dropped", "event = 'dropped'"),
                  ("spam_reports", "event = 'spamreport'"))
MINUTE_METRICS = (("processed", "event = 'processed'"), ("delivered", "event = 'delivered'"),
                  ("bounced_or_blocked", "event IN ('bounce', 'blocked')"), ("dropped", "event = 'dropped'"),
                  ("deferred", "event = 'deferred'"), ("opens_or_clicks", "event IN ('open', 'click')"),
                  ("spam_reports", "event = 'spamreport'"))
NO_EVENT = "no event column in the exports"


def _iso(dt) -> str | None:
    if dt is None:
        return None
    if isinstance(dt, datetime):
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt.strftime("%Y-%m-%dT%H:%M:%S") + (f".{dt.microsecond:06d}" if dt.microsecond else "") + "Z"
    return str(dt)


def _parse_iso(s: str | None) -> datetime | None:
    if not s:
        return None
    return datetime.strptime(s.replace("Z", "")[:19], "%Y-%m-%dT%H:%M:%S")


def _lit(dt: datetime) -> str:
    return f"TIMESTAMP '{dt:%Y-%m-%d %H:%M:%S}'"


def _rows(con, sql: str, params=None) -> list[dict]:
    cur = con.execute(sql, params or [])
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _fix_times(rows: list[dict], *keys) -> list[dict]:
    for r in rows:
        for k in keys:
            r[k] = _iso(r.get(k))
    return rows


def ip_class(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return "not an IP address"
    kind = f"IPv{ip.version}"
    if ip.is_loopback:
        return f"{kind} loopback"
    if ip.is_private:
        return f"{kind} private or reserved"
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip.is_link_local:
        return f"{kind} special-purpose"
    return f"{kind} public"


_SCRIPT_GROUPS = {"CJK": "HAN/KANA", "HIRAGANA": "HAN/KANA", "KATAKANA": "HAN/KANA", "HANGUL": "HANGUL"}


def _scripts(label: str) -> set[str]:
    out = set()
    for ch in label:
        if ch.isalpha():
            word = unicodedata.name(ch, "UNKNOWN").split(" ")[0]
            out.add(_SCRIPT_GROUPS.get(word, word))
    return out


def idn_info(host: str) -> tuple[str, str, list[str]]:
    """(ASCII form, Unicode form or '' when the same, flags) of a link host, using Python's IDNA 2003 codec.

    The ASCII (xn--) form is what a resolver looks up; full-width letters and dots fold to ASCII, so variants of one
    host group together. Hosts the codec rejects are kept as read (backslash-escaped if not ASCII) and flagged.
    """
    h = host.strip()
    try:
        a = h.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        shown = h.lower().encode("ascii", "backslashreplace").decode("ascii")
        return shown, (h if shown != h.lower() else ""), ["not IDNA-convertible"]
    try:
        u = a.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        u = h
    flags = []
    if u != a:
        flags.append("IDN")
    mixed = sorted({x for label in u.split(".") if len(_scripts(label)) > 1 for x in _scripts(label)})
    if mixed:
        flags.append("mixed scripts in one label (" + "+".join(mixed) + ")")
    return a, (u if u != a else ""), flags


# ----- scope and consistency ---------------------------------------------------------------------------------

def _activity_entries(case: Case) -> list[dict]:
    return [e for e in case.evidence if e.get("role") == "parsed" and e["source_type"] == "sendgrid-activity-csv"]


def _stats_entries(case: Case) -> list[dict]:
    return [e for e in case.evidence if e.get("role") == "parsed" and e["source_type"] == "sendgrid-stats-json"]


def _plausible_range(entry: dict) -> tuple[datetime, datetime]:
    """[from, to) of plausible times for an export: the manifest's range, else 2009-01-01 to intake + 2 days."""
    rng = entry.get("ts_plausible_range") or {}
    lo, hi = _parse_iso(rng.get("from_utc")), _parse_iso(rng.get("to_utc"))
    if not hi:
        t = _parse_iso(entry["intake_utc"][:19] + "Z") if entry.get("intake_utc") else None
        hi = (t or datetime.now(timezone.utc).replace(tzinfo=None)) + PLAUSIBLE_AFTER_INTAKE
    return lo or PLAUSIBLE_FROM, hi


def dedup_basis(case: Case) -> dict:
    """How records repeated across exports are matched: verbatim rows, or canonical fields when layouts differ."""
    act = _activity_entries(case)
    layouts = {tuple(e.get("header") or ()) for e in act}
    if len(layouts) <= 1:
        return {"basis": "verbatim", "fields": None,
                "note": "records identical in every field (same column names and values) are matched"}
    common = [f for f in DEDUP_FIELDS if all(f in (e.get("column_map") or {}) for e in act)]
    missing = [f for f in DEDUP_REQUIRED if not all(f in (e.get("column_map") or {}) for e in act)]
    if missing:
        return {"basis": "verbatim", "fields": None,
                "note": f"the exports have different column layouts, but not every export has a column for "
                        f"{', '.join(missing)}, so only records identical in every field are matched; copies of "
                        f"one event in exports with different layouts are counted more than once"}
    return {"basis": "canonical", "fields": common + ["ts (to the second)"],
            "note": f"the exports have different column layouts, so a record is matched on the fields every export "
                    f"has ({', '.join(common)}) and its time truncated to the second"}


def _json_table(con, name: str, cols: dict[str, list]) -> None:
    """A temp table of VARCHAR columns from Python lists, bound as one JSON parameter per column."""
    sel = ", ".join(f"unnest(from_json(?, '[\"VARCHAR\"]')) AS {c}" for c in cols)
    con.execute(f"CREATE OR REPLACE TEMP TABLE {name} AS SELECT {sel}",
                [json.dumps(list(v), ensure_ascii=True) for v in cols.values()])


def _idn_keys(con, table: str) -> None:
    """Set ``akey`` to the address with its domain in IDNA ASCII form, for addresses in ``table`` whose domain is not
    plain ASCII or holds an 'xn--' label (every other address is its own key)."""
    rows = [r[0] for r in con.execute(f"""
        SELECT DISTINCT addr FROM {table}
        WHERE contains(addr, '@') AND (strlen(addr) <> length(addr) OR contains(addr, 'xn--'))""").fetchall()]
    old, new = [], []
    for a in rows:
        lp, _, dom = a.rpartition("@")
        asc, _u, flags = idn_info(dom)
        if lp and "not IDNA-convertible" not in flags and f"{lp}@{asc}" != a:
            old.append(a)
            new.append(f"{lp}@{asc}")
    if old:
        _json_table(con, "vk_idn_tmp", {"addr": old, "akey": new})
        con.execute(f"UPDATE {table} SET akey = m.akey FROM vk_idn_tmp m WHERE {table}.addr = m.addr")
        con.execute("DROP TABLE vk_idn_tmp")


def _redact_spaced(con, table: str, col: str, lower_col: str | None = None, where: str | None = None) -> None:
    """Replace recipient addresses written with spaces around '@' or as 'name at domain' in ``table.col`` with
    <email>. Only text that reads as a recipient address of the case is replaced ('at' is also an ordinary word)."""
    cond = f" AND {where}" if where else ""
    values = [r[0] for r in con.execute(f"""
        SELECT DISTINCT {col} FROM {table}
        WHERE {col} IS NOT NULL{cond}
              AND (regexp_matches({col}, '[@＠﹫]') OR regexp_matches({col}, '(?i)\\sat\\s'))""").fetchall()]
    if not values:
        return
    found: list[tuple[str, list[tuple[int, int, list[str]]]]] = []
    wanted: set[str] = set()
    for v in values:
        spans = []
        for m in SPACED_EMAIL.finditer(v):
            labels = m.group(2).lower().split(".")
            # The domain may run into the next word ('victim.example.Next'): try it whole, then without its last
            # labels, down to two labels.
            options = [(m.start(), m.start(2) + len(".".join(m.group(2).split(".")[:k])),
                        f"{m.group(1).lower()}@{'.'.join(labels[:k])}") for k in range(len(labels), 1, -1)]
            spans.append((m.start(), m.end(), options))
            wanted.update(o[2] for o in options)
        if spans:
            found.append((v, spans))
    if not wanted:
        return
    _json_table(con, "vk_spaced_tmp", {"addr": sorted(wanted)})
    hits = {r[0] for r in con.execute("SELECT addr FROM vk_spaced_tmp SEMI JOIN vk_recipients USING (addr)").fetchall()}
    con.execute("DROP TABLE vk_spaced_tmp")
    old, new = [], []
    for v, spans in found:
        out, pos = [], 0
        for _start, _end, options in spans:
            hit = next((o for o in options if o[2] in hits), None)
            if hit is None:
                continue
            out.append(v[pos:hit[0]] + "<email>")
            pos = hit[1]
        if out:
            old.append(v)
            new.append("".join(out) + v[pos:])
    if old:
        _json_table(con, "vk_spaced_map", {"old": old, "new": new})
        extra = f", {lower_col} = lower(m.new)" if lower_col else ""
        con.execute(f"UPDATE {table} SET {col} = m.new{extra} FROM vk_spaced_map m WHERE {table}.{col} = m.old{cond}")
        con.execute("DROP TABLE vk_spaced_map")


def rep_macro(name: str, fold: str, boundary: str, fallback: str) -> str:
    """SQL for a temp macro ``name(s, lit, ph)``: every occurrence of ``lit`` (already folded) in ``s`` folded by
    ``fold`` (an expression in vk_t), whose neighbouring characters (or the start or end of the text) do not match
    the one-character regular expression ``boundary``, is replaced by ``ph``; the rest of ``s`` keeps its case. The
    text is split on the literal rather than searched with a regular expression built per row, which would be
    compiled again for every row. When folding changes the text's length, ``fallback`` (a regular expression in
    ``lit`` whose groups 1 and 2 are the boundaries) is used instead, applied twice. NULL or '' leaves the text
    unchanged; so does a NULL text."""
    f = fold.format(t="vk_t")

    def side(piece: str, edge: str, other: str, at_end: str) -> str:
        return (f"NOT regexp_full_match(CASE WHEN {piece} <> '' THEN {edge}({piece}, 1) WHEN {at_end} THEN '' "
                f"ELSE {other}(lit, 1) END, '{boundary}')")
    ok = (side("vk_p[vk_i]", "right", "right", "vk_i = 1") + " AND "
          + side("vk_p[vk_i + 1]", "left", "left", "vk_i + 1 = len(vk_p)"))
    return f"""CREATE OR REPLACE TEMP MACRO {name}(s, lit, ph) AS
        list_transform([s], lambda vk_t:
            CASE WHEN lit IS NULL OR lit = '' OR vk_t IS NULL OR NOT contains({f}, lit) THEN vk_t
                 WHEN length({f}) <> length(vk_t)
                 THEN vk_fixph(regexp_replace(regexp_replace(vk_t, {fallback}, '\\1' || ph || '\\2', 'g'),
                                              {fallback}, '\\1' || ph || '\\2', 'g'))
                 ELSE vk_fixph(list_transform([string_split({f}, lit)], lambda vk_p:
                     array_to_string(list_transform(range(1, len(vk_p) + 1), lambda vk_i:
                         substr(vk_t, vk_pos(vk_p, vk_i - 1, length(lit)), length(vk_p[vk_i]))
                         || CASE WHEN vk_i = len(vk_p) THEN ''
                                 WHEN {ok} THEN ph
                                 ELSE substr(vk_t, vk_pos(vk_p, vk_i, length(lit)) - length(lit), length(lit)) END),
                         ''))[1]) END)[1]"""


def _mask_macros(con) -> None:
    """Macros that replace recipient mailbox names in text (see MASK_BEFORE and rep_macro). A placeholder that a
    replacement cut into ('<<rcpt-mailbox>>' when the mailbox name is 'email') is restored. Each macro binds its text
    once through a one-element list (list_transform), so macros nested in one another do not repeat their
    arguments' work."""
    con.execute(f"""CREATE OR REPLACE TEMP MACRO vk_fixph(s) AS
                    regexp_replace(s, '<[^<>\\s]*(<rcpt-[a-z]+>)[^<>\\s]*>', '\\1', 'g')""")
    # 1-based position in a text of what follows its first k pieces and k occurrences of a literal of length n.
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_pos(p, k, n) AS
                   CAST(1 + coalesce(list_sum(list_transform(p[1:k], lambda vk_q: length(vk_q))), 0) + k * n
                        AS BIGINT)""")
    # lit: one mailbox name (lower case), replaced case-insensitively wherever the characters around it are not
    # ASCII letters or digits.
    con.execute(rep_macro("vk_mask_tok", "lower({t})", "[a-z0-9]",
                          f"'(?i){MASK_BEFORE}' || regexp_escape(lit) || '{MASK_AFTER}'"))
    # alts: a list of mailbox names, longest first; NULL leaves the text unchanged.
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_mask_alt(s, alts, ph) AS
                   list_transform([s], lambda vk_s:
                       CASE WHEN alts IS NULL OR vk_s IS NULL THEN vk_s
                            ELSE list_reduce(list_concat([vk_s], alts), lambda vk_a, vk_n: vk_mask_tok(vk_a, vk_n, ph))
                       END)[1]""")


def _recipient_names(con) -> None:
    """vk_rlp: one row per distinct recipient mailbox name (local part) and domain, with the token it is looked up by
    in text and the rules that mask it there (see _mask_other_recipients)."""
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_rlp AS
        WITH r AS (SELECT DISTINCT lp, rdom, org FROM vk_rcpt_norm WHERE lp <> ''),
        k AS (SELECT lp, arg_max(t, (regexp_full_match(t, '[a-z0-9]+'), length(t), t)) AS key
              FROM (SELECT DISTINCT lp, unnest(regexp_extract_all(lp, '{NAME_TOKENS}')) AS t FROM r) GROUP BY lp)
        SELECT r.lp, r.rdom, r.org, coalesce(k.key, r.lp) AS key,
               regexp_matches(r.lp, '[._+''\\-]') AND length(r.lp) >= 4
                   AND regexp_matches(r.lp, '\\p{{L}}.*\\p{{L}}') AS anywhere,
               NOT (regexp_matches(r.lp, '[._+''\\-]') AND length(r.lp) >= 4) AND length(r.lp) >= 3
                   AND regexp_matches(r.lp, '\\p{{L}}.*\\p{{L}}') AND c.w IS NULL AS same_org
        FROM r LEFT JOIN k USING (lp) LEFT JOIN vk_common c ON c.w = r.lp""")


def _mask_other_recipients(con, texts_sql: str, orgs_sql: str) -> None:
    """vk_mt_alt(tid, alt, alt_w): for each text, the mailbox names of recipients that it spells out, as a list for
    vk_mask_alt (alt_w: those that are a single word, which can also be a name). ``texts_sql`` yields (tid, low): an
    id and the text lower-cased (NFC, e-mail-like tokens replaced); ``orgs_sql`` yields (tid, org): the organisation
    domain of a recipient of a record holding it.

    A recipient's mailbox name is masked in a text, with the boundaries of MASK_BEFORE, when
    - it holds a dot, '_', '-', '+' or an apostrophe, is 4 or more characters long and has 2 or more letters
      ('tina.turner', 'j_doe'), wherever it appears;
    - otherwise, it is 3 or more characters long with 2 or more letters and is not a common word ('jsmith',
      'jsmith2'), and the text was sent to someone at the same organisation domain (a colleague's name in 'jsmith has
      sent you a file');
    - whatever it is, the text also names the recipient's domain, in any spelling (Unicode or xn--, any case, with a
      trailing dot) or as a subdomain of it ('Hello ab, your mail.x-t.example mailbox' when ab@x-t.example is a
      recipient).
    Other names (shorter ones, common words) are masked only where they are the record's own recipient's
    (vk_mask_tok, per record)."""
    con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_mt_txt AS
                    SELECT row_number() OVER (ORDER BY tid) AS id, tid, low FROM ({texts_sql}) WHERE low <> ''""")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_mt_org AS
                    SELECT DISTINCT t.id, o.org FROM ({orgs_sql}) o JOIN vk_mt_txt t USING (tid)
                    WHERE o.org IS NOT NULL AND o.org <> ''""")
    # Tokens of the texts that are the lookup token of some recipient mailbox name (a name with no letter or digit,
    # such as '(.*)+', is looked up whole).
    con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_mt_tok AS
                    SELECT DISTINCT id, tok
                    FROM (SELECT id, unnest(regexp_extract_all(low, '{NAME_TOKENS}')
                                            || regexp_extract_all(low, '[^\\s,;:!?]+')) AS tok FROM vk_mt_txt)
                    WHERE tok IN (SELECT key FROM vk_rlp)""")
    # Domains named in the texts, in IDNA ASCII form, with every parent domain of two or more labels.
    con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_mt_dom0 AS
                    SELECT DISTINCT id, unnest(regexp_extract_all(low, '{DOMAIN_IN_TEXT}')) AS d FROM vk_mt_txt
                    WHERE id IN (SELECT id FROM vk_mt_tok) AND regexp_matches(low, '[.。．｡]')""")
    odd = [r[0] for r in con.execute("""SELECT DISTINCT d FROM vk_mt_dom0
                                        WHERE strlen(d) <> length(d) OR contains(d, 'xn--')""").fetchall()]
    conv = [(d, idn_info(d)[0]) for d in odd]
    _json_table(con, "vk_mt_idn", {"d": [d for d, _ in conv], "a": [a for _, a in conv]})
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_mt_dom AS
                   WITH a AS (SELECT DISTINCT id, rtrim(coalesce(m.a, x.d), '.') AS d
                              FROM vk_mt_dom0 x LEFT JOIN vk_mt_idn m USING (d)),
                   l AS (SELECT id, string_split(d, '.') AS labels FROM a)
                   SELECT DISTINCT id, dom FROM (
                       SELECT id, array_to_string(labels[i:], '.') AS dom
                       FROM (SELECT id, labels, unnest(range(1, len(labels))) AS i FROM l))
                   WHERE dom IN (SELECT rdom FROM vk_rlp)""")
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_mt_alt AS
        WITH c AS (
            SELECT t.id, r.lp FROM vk_mt_tok t JOIN (SELECT DISTINCT key, lp FROM vk_rlp WHERE anywhere) r
                 ON r.key = t.tok
            UNION
            SELECT t.id, r.lp FROM vk_mt_tok t JOIN vk_mt_org o USING (id)
                 JOIN vk_rlp r ON r.key = t.tok AND r.org = o.org WHERE r.same_org
            UNION
            SELECT t.id, r.lp FROM vk_mt_tok t JOIN vk_mt_dom d USING (id)
                 JOIN vk_rlp r ON r.key = t.tok AND r.rdom = d.dom)
        SELECT x.tid, list(c.lp ORDER BY length(c.lp) DESC, c.lp) AS alt,
               list(c.lp ORDER BY length(c.lp) DESC, c.lp) FILTER (WHERE regexp_full_match(c.lp, '\\p{{L}}+'))
                   AS alt_w
        FROM c JOIN vk_mt_txt x USING (id)
        WHERE contains(x.low, c.lp) AND vk_mask_tok(x.low, c.lp, chr(1)) <> x.low
        GROUP BY x.tid""")
    for t in ("vk_mt_txt", "vk_mt_org", "vk_mt_tok", "vk_mt_dom0", "vk_mt_idn", "vk_mt_dom"):
        con.execute(f"DROP TABLE {t}")


def prepare(case: Case, con) -> dict:
    """Restrict analysis to evidence in the manifest and check the store against it before anything is computed.
    Returns how cross-export duplicates were matched."""
    act, sts = _activity_entries(case), _stats_entries(case)
    con.execute("CREATE OR REPLACE TEMP TABLE vk_ids (evidence_id INTEGER, ts_lo TIMESTAMP, ts_hi TIMESTAMP)")
    if act + sts:
        con.executemany("INSERT INTO vk_ids VALUES (?, ?, ?)",
                        [[e["evidence_id"], *_plausible_range(e)] for e in act + sts])
    counts = dict(con.execute("SELECT evidence_id, count(*) FROM sg_event GROUP BY 1").fetchall())
    rejects = dict(con.execute("SELECT evidence_id, count(DISTINCT line) FROM sg_reject GROUP BY 1").fetchall())
    stats = dict(con.execute("SELECT evidence_id, count(*) FROM sg_stats GROUP BY 1").fetchall())
    problems = []
    for e in act:
        eid = e["evidence_id"]
        if counts.get(eid, 0) != e.get("records_parsed"):
            problems.append(f"evidence {eid}: store has {counts.get(eid, 0):,} records, manifest says "
                            f"{e.get('records_parsed'):,}")
        if rejects.get(eid, 0) != e.get("records_rejected", 0):
            problems.append(f"evidence {eid}: store has {rejects.get(eid, 0):,} rejected records, manifest says "
                            f"{e.get('records_rejected', 0):,}")
    for e in sts:
        if stats.get(e["evidence_id"], 0) != e.get("stats_rows", 0):
            problems.append(f"evidence {e['evidence_id']}: store has {stats.get(e['evidence_id'], 0):,} statistics "
                            f"values, manifest says {e.get('stats_rows', 0):,}")
    if problems:
        raise CaseError("the evidence store does not match the manifest, so no report was written: "
                        + "; ".join(problems) + ". Run 'valkyrie-ir verify'; to rebuild, create a new case and "
                        "intake the same files.")
    # An intake that found a timestamp implausible stored it without a time (ts_utc NULL) and counted it in the
    # manifest (ts_implausible). Re-read those raw values with the same settings so they can be listed.
    con.execute("CREATE OR REPLACE TEMP TABLE vk_reparsed (evidence_id INTEGER, ordinal BIGINT, ts TIMESTAMP)")
    from valkyrie_ir.sendgrid.ingest import ts_parse_sql
    for e in act:
        if int(e.get("ts_implausible") or 0) > 0:
            con.execute(f"""INSERT INTO vk_reparsed
                            SELECT evidence_id, ordinal, {ts_parse_sql('ts_raw', e.get('assume_tz') or 'UTC',
                                                                      e.get('ts_format'))}
                            FROM sg_event WHERE evidence_id = ? AND ts_utc IS NULL""", [e["evidence_id"]])
    # ts_utc is the usable time (NULL when implausible); ts_parsed is what the timestamp reads as.
    con.execute("""CREATE OR REPLACE TEMP VIEW vk_event AS
                    SELECT e.* REPLACE (CASE WHEN e.ts_utc >= i.ts_lo AND e.ts_utc < i.ts_hi
                                             THEN e.ts_utc END AS ts_utc),
                           coalesce(e.ts_utc, r.ts) AS ts_parsed
                    FROM sg_event e JOIN vk_ids i USING (evidence_id)
                         LEFT JOIN vk_reparsed r USING (evidence_id, ordinal)""")
    con.execute("""CREATE OR REPLACE TEMP VIEW vk_stats AS
                   SELECT s.* FROM sg_stats s SEMI JOIN vk_ids USING (evidence_id)""")
    con.execute("""CREATE OR REPLACE TEMP VIEW vk_reject AS
                   SELECT r.* FROM sg_reject r SEMI JOIN vk_ids USING (evidence_id)""")
    # Duplicates across evidence files (overlapping slices) are removed from analysis, not from the store. A record
    # is a duplicate when another file holds the same record at the same occurrence number. Records repeated inside
    # one file are all kept.
    dedup = dedup_basis(case)
    if dedup["basis"] == "canonical":
        cols = [f for f in DEDUP_FIELDS if f in dedup["fields"]]
        keys = [f"{c} AS k_{c}" for c in cols] + [
            "coalesce(strftime(date_trunc('second', ts_parsed), '%Y-%m-%dT%H:%M:%S'), 'raw:' || coalesce(ts_raw, '')) "
            "AS k_ts"]
        names = ", ".join([f"k_{c}" for c in cols] + ["k_ts"])
    else:
        keys, names = ["row_sha256 AS k_row"], "k_row"
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_dup AS
        WITH k0 AS (SELECT evidence_id, ordinal, {', '.join(keys)} FROM vk_event),
        k AS (SELECT *, row_number() OVER (PARTITION BY evidence_id, {names} ORDER BY ordinal) AS occ FROM k0),
        r AS (
            SELECT evidence_id, ordinal,
                   row_number() OVER (PARTITION BY {names}, occ ORDER BY evidence_id, ordinal) AS rk,
                   first_value(evidence_id) OVER (PARTITION BY {names}, occ ORDER BY evidence_id, ordinal)
                       AS dup_of_evidence_id
            FROM k)
        SELECT evidence_id, ordinal, dup_of_evidence_id FROM r WHERE rk > 1""")
    con.execute("""CREATE OR REPLACE TEMP VIEW sg_ev AS
                   SELECT e.* FROM vk_event e ANTI JOIN vk_dup d USING (evidence_id, ordinal)""")
    total, dups, kept = con.execute("""SELECT (SELECT count(*) FROM vk_event), (SELECT count(*) FROM vk_dup),
                                              (SELECT count(*) FROM sg_ev)""").fetchone()
    if kept != total - dups:
        raise CaseError(f"internal check failed: {total:,} records minus {dups:,} duplicates is not {kept:,}")
    con.execute(f"""CREATE OR REPLACE TEMP MACRO vk_redact(s) AS
                    regexp_replace(regexp_replace(s, '{EMAIL_TOKEN}', '<email>', 'g'), '{OBFUSCATED_EMAIL}', '<email>',
                                   'g')""")
    # The address in a From value or a recipient value, normalised: Unicode NFC; 'mailto:' dropped; '(at)', '[at]',
    # '&#64;', '%40', '＠' and '﹫' read as '@'; the <...> part, else the first e-mail-like token (a display name is
    # dropped); lower case; trailing dots removed. '' when there is none.
    con.execute(f"""CREATE OR REPLACE TEMP MACRO vk_atnorm(s) AS
                    trim(replace(replace(replace(regexp_replace(regexp_replace(nfc_normalize(s), '(?i)mailto:', '',
                                                                               'g'),
                                                                '{AT_FORMS}', '@', 'g'), '%40', '@'), '＠', '@'),
                                 '﹫', '@'))""")
    # A value with more than one '@' is not read as an address (it is shown redacted instead).
    con.execute(f"""CREATE OR REPLACE TEMP MACRO vk_addr(s) AS
                    rtrim(lower(trim(regexp_extract(
                        CASE WHEN regexp_full_match(vk_atnorm(s), '[^\\s<>@]+@[^\\s<>@]+') THEN vk_atnorm(s)
                             ELSE coalesce(nullif(regexp_extract(vk_atnorm(s), '<([^<>]*)>', 1), ''),
                                           regexp_extract(vk_atnorm(s), '{EMAIL_TOKEN}', 0)) END,
                        '^[^@]*(?:@[^@]*)?$', 0))), '.')""")
    # The mailbox an address delivers to: a '+tag' after the local part is dropped ('anna+news@x' is anna@x).
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_bkey(a) AS regexp_replace(a, '^([^@+]+)\\+[^@]*@', '\\1@')""")
    _mask_macros(con)
    # Words too common to treat as recipient-specific when they appear in a subject (role mailboxes such as info@,
    # first names that are words such as Bill, function words in the languages the guesser knows).
    from valkyrie_ir import knowledge
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_common AS
                   SELECT DISTINCT unnest(from_json(?, '["VARCHAR"]')) AS w""",
                [json.dumps(sorted(knowledge.common_words()), ensure_ascii=True)])
    # Every recipient value with its normalised address (addr), the key it is compared on (akey: addr with an
    # internationalised domain in its IDNA ASCII form, so 'xn--' and Unicode spellings match; bkey: akey without a
    # '+tag'), its mailbox name (lp), domain (rdom, ASCII form) and organisation domain (org).
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_rcpt_norm AS
                   SELECT email, vk_addr(email) AS addr, vk_addr(email) AS akey
                   FROM (SELECT DISTINCT email FROM sg_ev WHERE email <> '')""")
    _idn_keys(con, "vk_rcpt_norm")
    doms = [r[0] for r in con.execute("""SELECT DISTINCT regexp_extract(akey, '@([^@]*)$', 1) FROM vk_rcpt_norm
                                         WHERE contains(akey, '@') ORDER BY 1""").fetchall()]
    _json_table(con, "vk_rorg", {"rdom": doms, "org": [knowledge.registrable_domain(d)[0] for d in doms]})
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_rcpt_norm AS
                   SELECT n.email, n.addr, n.akey, vk_bkey(n.akey) AS bkey, x.lp, x.rdom, o.org
                   FROM vk_rcpt_norm n
                        CROSS JOIN LATERAL (
                            SELECT CASE WHEN contains(n.akey, '@') THEN regexp_extract(n.akey, '^(.*)@[^@]*$', 1)
                                        ELSE '' END AS lp,
                                   CASE WHEN contains(n.akey, '@') THEN regexp_extract(n.akey, '@([^@]*)$', 1)
                                        ELSE '' END AS rdom) x
                        LEFT JOIN vk_rorg o USING (rdom)""")
    con.execute("DROP TABLE vk_rorg")
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_recipients AS
                   SELECT DISTINCT akey AS addr, bkey FROM vk_rcpt_norm WHERE contains(akey, '@')""")
    _recipient_names(con)
    # One row per distinct From value: its address (normalised as recipient addresses are), the sender key shown in
    # reports, its display name with every e-mail-like token replaced, whether the address is also a recipient
    # address anywhere in the case (shown as '<recipient address>@domain', or withheld where it is the record's own
    # recipient), and whether its local part (without a '+tag') is shown as '<rcpt-mailbox>' (lp_masked): a
    # recipient mailbox name that is masked wherever it appears, or one the address is personalised with (below).
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_from_map AS
        SELECT from_addr, addr, addr AS akey, CASE WHEN addr <> '' THEN addr ELSE vk_redact(f) END AS sender,
               trim(vk_redact(CASE WHEN regexp_matches(f, '<[^<>]*>')
                                   THEN regexp_extract(f, '(?s)^(.*?)<[^<>]*>(.*)$', 1) || ' ' ||
                                        regexp_extract(f, '(?s)^(.*?)<[^<>]*>(.*)$', 2)
                                   WHEN addr <> '' THEN regexp_replace(f, '{EMAIL_TOKEN}', '')
                                   ELSE '' END), ' "''()') AS display_name,
               false AS is_recipient
        FROM (SELECT from_addr, nfc_normalize(from_addr) AS f, vk_addr(from_addr) AS addr
              FROM (SELECT DISTINCT from_addr FROM sg_ev WHERE from_addr <> ''))""")
    _idn_keys(con, "vk_from_map")
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_from_map AS
                   SELECT f.*, vk_bkey(f.akey) AS bkey,
                          CASE WHEN contains(f.akey, '@') THEN regexp_extract(vk_bkey(f.akey), '^(.*)@[^@]*$', 1)
                               ELSE '' END AS flp,
                          CASE WHEN contains(f.akey, '@') THEN regexp_extract(f.akey, '@([^@]*)$', 1) ELSE '' END
                              AS fdom,
                          false AS lp_masked
                   FROM vk_from_map f""")
    con.execute("""UPDATE vk_from_map SET is_recipient = true
                   WHERE contains(akey, '@') AND bkey IN (SELECT bkey FROM vk_recipients)""")
    con.execute("""UPDATE vk_from_map SET lp_masked = true
                   WHERE flp <> '' AND NOT is_recipient AND flp IN (SELECT lp FROM vk_rlp WHERE anywhere)""")
    # A From address personalised per recipient: every record it was sent with went to a recipient whose mailbox name
    # is its local part, or to a colleague of such a recipient at the same organisation domain ('anna.k@mailer.example'
    # to anna.k@x). A fixed sender that only some recipients share a mailbox name with ('hr@payroll.example' to
    # hr@x and to everyone else) is not masked: it shows nothing about those recipients.
    con.execute("""
        UPDATE vk_from_map SET lp_masked = true
        FROM (SELECT f.from_addr
              FROM sg_ev e JOIN vk_from_map f USING (from_addr) JOIN vk_rcpt_norm r USING (email)
                   LEFT JOIN (SELECT DISTINCT lp, org FROM vk_rlp WHERE same_org) b ON b.lp = f.flp AND b.org = r.org
              WHERE f.flp <> '' AND NOT f.is_recipient AND NOT f.lp_masked
              GROUP BY 1 HAVING bool_and(f.flp = r.lp OR b.lp IS NOT NULL)) x
        WHERE vk_from_map.from_addr = x.from_addr""")
    # Subjects and bounce reasons (Unicode NFC) with e-mail-like tokens replaced, once per distinct value (subjects
    # also lower-cased for matching).
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_subject AS
                   SELECT subject, r AS redacted, lower(r) AS redacted_lower
                   FROM (SELECT subject, vk_redact(nfc_normalize(subject)) AS r
                         FROM (SELECT DISTINCT subject FROM sg_ev WHERE subject <> ''))""")
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_reason AS
                   SELECT reason, vk_redact(nfc_normalize(reason)) AS redacted
                   FROM (SELECT DISTINCT reason FROM sg_ev WHERE reason <> '')""")
    # A recipient address written with spaces around '@' or as 'name at domain' becomes <email> as well.
    _redact_spaced(con, "vk_subject", "redacted", lower_col="redacted_lower")
    _redact_spaced(con, "vk_from_map", "display_name")
    _redact_spaced(con, "vk_from_map", "sender", where="addr = ''")
    _redact_spaced(con, "vk_reason", "redacted")
    # Other recipients' mailbox names in subjects, reasons, display names, From values without an address and link
    # hosts (the record's own recipient is masked per record where each is shown). For subjects they are kept as an
    # alternation (alt) and masked where a subject is shown or made into a template, after the recipient's own name
    # has been found in it ('Hola Maria' to maria.garcia@x is a name even when maria@x is a recipient too).
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_mt_rec AS
                   SELECT DISTINCT e.subject, e.reason, e.from_addr, e.url_domain, r.org
                   FROM sg_ev e JOIN vk_rcpt_norm r USING (email) WHERE r.org IS NOT NULL""")
    _mask_other_recipients(con, """
        SELECT 'S' || subject AS tid, redacted_lower AS low FROM vk_subject
        UNION ALL SELECT 'R' || reason, lower(redacted) FROM vk_reason
        UNION ALL SELECT 'D' || from_addr, lower(display_name) FROM vk_from_map WHERE display_name <> ''
        UNION ALL SELECT 'F' || from_addr, lower(sender) FROM vk_from_map WHERE addr = ''
        UNION ALL SELECT 'H' || url_domain, lower(nfc_normalize(url_domain))
                  FROM (SELECT DISTINCT url_domain FROM sg_ev WHERE url_domain IS NOT NULL)""", """
        SELECT DISTINCT 'S' || subject AS tid, org FROM vk_mt_rec WHERE subject <> ''
        UNION ALL SELECT DISTINCT 'R' || reason, org FROM vk_mt_rec WHERE reason <> ''
        UNION ALL SELECT DISTINCT 'D' || from_addr, org FROM vk_mt_rec WHERE from_addr <> ''
        UNION ALL SELECT DISTINCT 'F' || from_addr, org FROM vk_mt_rec WHERE from_addr <> ''
        UNION ALL SELECT DISTINCT 'H' || url_domain, org FROM vk_mt_rec WHERE url_domain IS NOT NULL""")
    con.execute("DROP TABLE vk_mt_rec")
    con.execute("ALTER TABLE vk_subject ADD COLUMN alt VARCHAR[]")
    con.execute("ALTER TABLE vk_subject ADD COLUMN alt_w VARCHAR[]")
    con.execute("""UPDATE vk_subject SET alt = m.alt, alt_w = m.alt_w FROM vk_mt_alt m
                   WHERE m.tid = 'S' || vk_subject.subject""")
    con.execute(f"""UPDATE vk_reason SET redacted = vk_mask_alt(redacted, m.alt, '{MBOX}')
                    FROM vk_mt_alt m WHERE m.tid = 'R' || vk_reason.reason""")
    con.execute(f"""UPDATE vk_from_map SET display_name = vk_mask_alt(display_name, m.alt, '{MBOX}')
                    FROM vk_mt_alt m WHERE m.tid = 'D' || vk_from_map.from_addr""")
    con.execute(f"""UPDATE vk_from_map SET sender = vk_mask_alt(sender, m.alt, '{MBOX}')
                    FROM vk_mt_alt m WHERE m.tid = 'F' || vk_from_map.from_addr AND vk_from_map.addr = ''""")
    # Link hosts that spell out a recipient: other recipients' mailbox names, and the clicking recipient's own domain
    # and mailbox name, are masked; anything left that reads as an address becomes <email>. masked is NULL when the
    # host is unchanged.
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_click AS
        SELECT evidence_id, ordinal, url_domain, CASE WHEN m1 <> host THEN m1 END AS masked
        FROM (SELECT e.evidence_id, e.ordinal, e.url_domain, lower(nfc_normalize(e.url_domain)) AS host,
                     vk_redact(vk_mask_tok(vk_mask_tok(vk_mask_tok(vk_mask_alt(lower(nfc_normalize(e.url_domain)),
                                                                               m.alt, '{MBOX}'),
                                                                   r.rdom, '<rcpt-domain>'),
                                                       lower(rtrim(e.email_domain, '.')), '<rcpt-domain>'),
                                           r.lp, '{MBOX}')) AS m1
              FROM sg_ev e LEFT JOIN vk_rcpt_norm r USING (email) LEFT JOIN vk_mt_alt m ON m.tid = 'H' || e.url_domain
              WHERE e.url_domain IS NOT NULL)""")
    con.execute("DROP TABLE vk_mt_alt")
    # Link hosts: grouped on their IDNA ASCII form, with the Unicode form and flags next to it. Only hosts that are
    # not plain ASCII, or that hold an xn-- label, need converting; any other host is its own ASCII form.
    hosts = [r[0] for r in con.execute("""
        SELECT DISTINCT url_domain FROM sg_ev
        WHERE url_domain IS NOT NULL AND (strlen(url_domain) <> length(url_domain) OR contains(url_domain, 'xn--'))
        ORDER BY 1""").fetchall()]
    keyinfo: dict[str, tuple[str, set]] = {}
    pairs = []
    for h in hosts:
        a, u, flags = idn_info(h)
        pairs.append((h, a))
        prev = keyinfo.get(a)
        keyinfo[a] = (prev[0] if prev and prev[0] else u, (prev[1] if prev else set()) | set(flags))
    keys = sorted(keyinfo.items())

    def arr(values) -> str:   # one JSON parameter per column: binding Python lists or rows one by one is slow
        return json.dumps(list(values), ensure_ascii=True)
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_link_map AS
                   SELECT unnest(from_json(?, '["VARCHAR"]')) AS url_domain,
                          unnest(from_json(?, '["VARCHAR"]')) AS ascii""",
                [arr(p[0] for p in pairs), arr(p[1] for p in pairs)])
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_link_key AS
                   SELECT unnest(from_json(?, '["VARCHAR"]')) AS ascii, unnest(from_json(?, '["VARCHAR"]')) AS unicode,
                          unnest(from_json(?, '["VARCHAR"]')) AS flags""",
                [arr(a for a, _ in keys), arr(u for _, (u, _f) in keys),
                 arr("; ".join(sorted(f)) for _, (_u, f) in keys)])
    return dedup


def field_availability(case: Case) -> dict[str, dict]:
    """For each canonical field: in all, some or none of the parsed activity exports (by column mapping)."""
    act = _activity_entries(case)
    out = {}
    for f in ALIASES:
        have = [e["evidence_id"] for e in act if f in e.get("column_map", {})]
        missing = [e["evidence_id"] for e in act if f not in e.get("column_map", {})]
        out[f] = {"state": "none" if not have else ("all" if not missing else "some"),
                  "present_in": have, "missing_in": missing}
    return out


# ----- per-file coverage -------------------------------------------------------------------------------------

def file_coverage(con, entry: dict) -> dict:
    eid = entry["evidence_id"]
    has_event = "event" in entry.get("column_map", {})
    base = _rows(con, """
        SELECT count(*) AS records, count(ts_parsed) AS ts_parsed, count(ts_utc) AS ts_usable,
               min(ts_utc) AS first_all, max(ts_utc) AS last_all,
               min(ts_utc) FILTER (WHERE event = 'processed') AS first_proc,
               max(ts_utc) FILTER (WHERE event = 'processed') AS last_proc,
               count(*) FILTER (WHERE event = 'processed') AS processed,
               count(*) FILTER (WHERE ts_assumed_tz) AS ts_assumed_tz,
               list(DISTINCT ts_precision ORDER BY ts_precision) FILTER (WHERE ts_precision IS NOT NULL) AS precisions
        FROM vk_event WHERE evidence_id = ?""", [eid])[0]
    # Implausible times still in the store are NULL in vk_event.ts_utc. Those an intake stored without a time are
    # counted in the manifest (ts_implausible); they are among the records without a time and never among the
    # store's implausible ones.
    store_impl = base["ts_parsed"] - base["ts_usable"]
    no_time = base["records"] - base["ts_parsed"]
    reparsed = con.execute("SELECT count(ts) FROM vk_reparsed WHERE evidence_id = ?", [eid]).fetchone()[0]
    intake_impl = min(max(int(entry.get("ts_implausible") or 0) - reparsed, 0), no_time)
    implausible = store_impl + intake_impl
    outliers = _rows(con, """
        SELECT ordinal, record_id, ts_raw, ts_parsed FROM vk_event
        WHERE evidence_id = ? AND ts_parsed IS NOT NULL AND ts_utc IS NULL ORDER BY ordinal LIMIT ?""",
                     [eid, OUTLIERS_SHOWN])
    order = _rows(con, """
        SELECT count(*) FILTER (WHERE ts_utc > prev) AS up, count(*) FILTER (WHERE ts_utc < prev) AS down
        FROM (SELECT ts_utc, lag(ts_utc) OVER (ORDER BY ordinal) AS prev FROM vk_event WHERE evidence_id = ?
              AND ts_utc IS NOT NULL)""", [eid])[0]
    rejects = _rows(con, """SELECT line, list(DISTINCT error_type ORDER BY error_type) AS errors FROM vk_reject
                            WHERE evidence_id = ? GROUP BY line ORDER BY line""", [eid])
    rejected = len(rejects)
    total = base["records"] + rejected
    use_proc = has_event and base["processed"] > 0
    first = base["first_proc"] if use_proc else base["first_all"]
    last = base["last_proc"] if use_proc else base["last_all"]
    basis = "'processed' (send) events" if use_proc else "all events"
    out = {
        "evidence_id": eid,
        "records_parsed": base["records"],
        "records_rejected": rejected,
        "rejected_lines": [{"csv_line": r["line"], "errors": r["errors"]} for r in rejects],
        "reject_line_numbering": reject_line_numbering(entry),
        "records_total": total,
        "lines_unaccounted": entry.get("lines_unaccounted", 0),
        "line_stats": entry.get("line_stats"),
        "ts_unparsed": no_time - intake_impl,
        "ts_assumed_tz": base["ts_assumed_tz"],
        "ts_implausible": implausible,
        "implausible_records": [{"parsed_record": r["ordinal"], "record_id": r["record_id"], "ts_raw": r["ts_raw"],
                                 "read_as_utc": _iso(r["ts_parsed"])} for r in outliers],
        "assume_tz": entry.get("assume_tz"),
        "ts_precisions": base["precisions"] or [],
        "span_basis": basis,
        "first_utc": _iso(first), "last_utc": _iso(last),
        "all_events_first_utc": _iso(base["first_all"]), "all_events_last_utc": _iso(base["last_all"]),
        "processed_records": base["processed"] if has_event else None,
        "fields_not_in_export": entry.get("fields_not_in_export", []),
        "key_fields_not_in_export": entry.get("key_fields_not_in_export", []),
        "duplicate_header_names": entry.get("duplicate_header_names", []),
        "filter": entry.get("filter"),
    }
    if order["down"] == 0 and order["up"] > 0:
        out["sort_order"] = "ascending by time"
    elif order["up"] == 0 and order["down"] > 0:
        out["sort_order"] = "descending by time"
    elif order["up"] == 0 and order["down"] == 0:
        out["sort_order"] = "single timestamp or no usable timestamps"
    else:
        out["sort_order"] = f"unsorted ({order['down']:,} backward steps, {order['up']:,} forward steps)"

    findings = []
    if total == 0:
        findings.append("The export holds no records." + (" Its whole requested window is missing from the "
                                                           "evidence." if entry.get("requested_start") else ""))
    if rejected:
        findings.append(f"{rejected:,} record(s) could not be parsed and are excluded from analysis; their line "
                        f"numbers are listed in §3 and their text, up to DuckDB's limit, is kept in table sg_reject.")
    if out["lines_unaccounted"]:
        findings.append(f"{out['lines_unaccounted']:,} line(s) of the file were accepted at intake as not accounted "
                        f"for by parsed or rejected records (--accept-unaccounted-lines). Records were probably "
                        f"swallowed, so counts and the edges are lower bounds and the export may be larger than it "
                        f"looks.")
    if not has_event:
        findings.append("The export has no event column: send ('processed') counts, the send-based edges and "
                        "per-event results are not evaluable for it. If a column holds the event type, re-intake "
                        "with --map COLUMN=event in a new case.")
    elif base["records"] and not base["processed"]:
        findings.append("The export holds no 'processed' (send) events (for example an export filtered to other "
                        "event types): whether sends are missing in its window is not evaluable.")
    if out["key_fields_not_in_export"]:
        findings.append(f"Key fields not in this export: {', '.join(out['key_fields_not_in_export'])}. Results that "
                        f"depend on them are marked 'not in this export' or n/a.")
    if base["records"] and base["ts_usable"] == 0 and not implausible:
        findings.append("No record has a parseable timestamp, so nothing time-based can be evaluated. Check the "
                        "timestamp column and use --ts-format or --assume-tz in a new case.")
    elif out["ts_unparsed"]:
        findings.append(f"{out['ts_unparsed']:,} record(s) have a timestamp that could not be parsed; they are "
                        f"counted but absent from every time-based result.")
    if base["ts_assumed_tz"]:
        findings.append(f"{base['ts_assumed_tz']:,} timestamp(s) carry no time zone and were read as "
                        f"{entry.get('assume_tz')}; confirm the export's time zone.")
    if implausible:
        where = (f"; the first in the store is parsed record #{outliers[0]['ordinal']:,}, and those are listed in "
                 f"§3 and in implausible_timestamps.csv" if outliers else " (the intake stored them without a time)")
        findings.append(f"{implausible:,} timestamp(s) fall before 2009 or two days or more after the intake"
                        f"{where}. They are counted but excluded from spans, edges, gap checks and the hourly and "
                        f"minute series; check the timestamp column.")
    if out["duplicate_header_names"]:
        findings.append(f"Repeated column names: {', '.join(out['duplicate_header_names'])}. The first occurrence "
                        f"is used; every value is kept in the raw record.")
    cap = None
    upper = total + (out["lines_unaccounted"] or 0)
    if total == ACTIVITY_CSV_CAP:
        cap = "equal"
        findings.append(f"The record count equals the documented {ACTIVITY_CSV_CAP:,}-event export cap: this export "
                        f"is truncated.")
    elif ACTIVITY_CSV_CAP * 0.99 <= total < ACTIVITY_CSV_CAP:
        cap = "near"
        findings.append(f"The record count is within 1% of the documented {ACTIVITY_CSV_CAP:,}-event cap: treat "
                        f"the export as possibly truncated.")
    elif out["lines_unaccounted"] and upper >= ACTIVITY_CSV_CAP * 0.99:
        cap = "possible"
        findings.append(f"Parsed records, rejected records and unaccounted lines add up to {upper:,}, at or near "
                        f"the documented {ACTIVITY_CSV_CAP:,}-event cap: treat the export as possibly truncated.")
    out["cap"] = cap

    rs, re_ = _parse_iso(entry.get("requested_start")), _parse_iso(entry.get("requested_end"))
    edges = {"requested_start_utc": entry.get("requested_start"), "requested_end_utc": entry.get("requested_end"),
             "basis": basis}
    if not rs and not re_:
        edges["missing"] = "not evaluable"
        findings.append("No requested window was recorded (--requested-start/--requested-end), so the export's edges "
                        "cannot be checked against what was asked for. Add it with 'valkyrie-ir evidence annotate'.")
    elif not first:
        edges["missing"] = "whole window" if total == 0 else "not evaluable"
        if total:
            findings.append("A requested window was recorded, but no record has a usable timestamp to compare "
                            "with it.")
    else:
        window = (re_ - rs).total_seconds() if rs and re_ else None
        tol = max(120.0, window * 0.01) if window else 120.0
        start_gap = (first - rs).total_seconds() if rs else None
        end_gap = (re_ - last).total_seconds() if re_ else None
        edges.update({"start_gap_seconds": start_gap, "end_gap_seconds": end_gap, "tolerance_seconds": tol})
        if (start_gap is not None and start_gap < -tol) or (end_gap is not None and end_gap < -tol):
            findings.append(f"Some {basis} fall outside the requested window, or the recorded window is wrong.")
        short_start = start_gap is not None and start_gap > tol
        short_end = end_gap is not None and end_gap > tol
        if cap and short_end and not short_start:
            edges["missing"] = "end"
            findings.append(f"The export covers the START of the requested window. Everything after {_iso(last)} up "
                            f"to {entry['requested_end']} ({end_gap / 3600:,.1f} h) is missing from this file "
                            f"(judged on {basis}).")
        elif cap and short_start and not short_end:
            edges["missing"] = "start"
            findings.append(f"The export covers the END of the requested window. Everything from "
                            f"{entry['requested_start']} up to {_iso(first)} ({start_gap / 3600:,.1f} h) is missing "
                            f"from this file (judged on {basis}).")
        elif cap and short_start and short_end:
            edges["missing"] = "both"
            findings.append("Both edges fall short of the requested window and the count is at the cap.")
        elif cap:
            edges["missing"] = "unknown"
            findings.append("The edges match the requested window although the count is at the cap: which events "
                            "are missing cannot be told from this file.")
        elif short_start or short_end:
            edges["missing"] = "unknown"
            findings.append(f"The {basis} start or end well inside the requested window. Either nothing was sent at "
                            f"the edges or the export is incomplete; this file alone cannot tell which.")
        else:
            edges["missing"] = "none detected"
    if use_proc and base["last_all"] and base["last_all"] > base["last_proc"]:
        later = con.execute("""SELECT count(*) FROM vk_event WHERE evidence_id = ? AND ts_utc > ?""",
                            [eid, base["last_proc"]]).fetchone()[0]
        edges["non_send_events_after_last_send"] = later
    out["edges"] = edges

    gaps = []
    lo = max(first, rs) if first and rs else first
    hi = min(last, re_) if last and re_ else last
    if rs and re_ and first:
        lo, hi = rs, re_ - timedelta(seconds=1)
    out["gap_check"] = "not evaluable: no usable timestamps" if not (lo and hi) else "done"
    if lo and hi and lo <= hi:
        gaps = _empty_minutes(con, lo, hi, "evidence_id = ?" + (" AND event = 'processed'" if use_proc else ""),
                              [eid], table="vk_event")
        if gaps:
            findings.append(f"{sum(g['minutes'] for g in gaps):,} minute(s) between {_iso(lo)} and {_iso(hi)} "
                            f"have no {basis}, in {len(gaps):,} gap(s).")
    out["empty_minute_ranges"] = gaps
    out["findings"] = findings
    out["field_population"] = field_population(con, eid)
    return out


def _empty_minutes(con, lo: datetime, hi: datetime, where: str, params: list, table: str = "sg_ev") -> list[dict]:
    """Ranges of whole minutes from lo to hi (inclusive) without a matching record. Computed from the distinct
    minutes that have records, plus a sentinel minute on each side, so the cost does not grow with the span."""
    rows = con.execute(f"""
        WITH b AS (SELECT date_trunc('minute', CAST(? AS TIMESTAMP)) AS lo,
                          date_trunc('minute', CAST(? AS TIMESTAMP)) AS hi),
             c AS (SELECT DISTINCT date_trunc('minute', ts_utc) AS m FROM {table}
                   WHERE ts_utc IS NOT NULL AND {where}
                         AND ts_utc >= (SELECT lo FROM b) AND ts_utc < (SELECT hi FROM b) + INTERVAL 1 MINUTE),
             s AS (SELECT m FROM c UNION ALL SELECT lo - INTERVAL 1 MINUTE FROM b
                   UNION ALL SELECT hi + INTERVAL 1 MINUTE FROM b),
             g AS (SELECT lag(m) OVER (ORDER BY m) AS prev, m FROM s)
        SELECT prev + INTERVAL 1 MINUTE AS gap_from, m AS gap_to FROM g
        WHERE m - prev > INTERVAL 1 MINUTE ORDER BY 1""", [lo, hi] + params).fetchall()
    return [{"from_utc": _iso(a), "to_utc": _iso(b), "minutes": int((b - a).total_seconds() // 60)} for a, b in rows]


def field_population(con, eid: int) -> list[dict]:
    cols = ", ".join(
        f"count(*) FILTER (WHERE {f} <> '') AS {f}_populated, count(*) FILTER (WHERE {f} = '') AS {f}_empty, "
        f"count(*) FILTER (WHERE {f} IS NULL) AS {f}_absent" for f in POP_FIELDS)
    rows = _rows(con, f"""SELECT coalesce(event, '(no event column)') AS event, count(*) AS records, {cols}
                          FROM vk_event WHERE evidence_id = ? GROUP BY 1 ORDER BY records DESC, event""", [eid])
    out = []
    for r in rows:
        fields = {}
        for f in POP_FIELDS:
            if r[f"{f}_absent"] == r["records"]:
                fields[f] = {"state": "not_in_export"}
            else:
                fields[f] = {"state": "present", "populated": r[f"{f}_populated"], "empty": r[f"{f}_empty"]}
        out.append({"event": r["event"], "records": r["records"], "fields": fields})
    return out


# ----- across files ------------------------------------------------------------------------------------------

def _floor_minute(dt: datetime) -> datetime:
    return dt.replace(second=0, microsecond=0)


def _ceil_minute(dt: datetime) -> datetime:
    f = _floor_minute(dt)
    return f if f == dt else f + timedelta(minutes=1)


def _subtract(gaps: list[dict], intervals: list[tuple[datetime, datetime]]) -> list[dict]:
    """Gap ranges minus the intervals (widened to whole minutes)."""
    out = []
    for g in gaps:
        segs = [(_parse_iso(g["from_utc"]), _parse_iso(g["to_utc"]))]
        for a, b in intervals:
            a, b = _floor_minute(a), _ceil_minute(b)
            nxt = []
            for s, e in segs:
                if b <= s or a >= e:
                    nxt.append((s, e))
                    continue
                if s < a:
                    nxt.append((s, a))
                if b < e:
                    nxt.append((b, e))
            segs = nxt
        out += [{"from_utc": _iso(s), "to_utc": _iso(e), "minutes": int((e - s).total_seconds() // 60)}
                for s, e in segs if e > s]
    return out


def cross_file(con, case: Case, coverage: list[dict], dedup: dict) -> dict:
    dup = _rows(con, """SELECT evidence_id, dup_of_evidence_id AS duplicate_of_evidence_id, count(*) AS records
                        FROM vk_dup GROUP BY 1, 2 ORDER BY 1, 2""")
    within = con.execute("""SELECT coalesce(sum(n - 1), 0) FROM (SELECT count(*) AS n FROM vk_event
                            GROUP BY evidence_id, row_sha256 HAVING count(*) > 1)""").fetchone()[0]
    semantic = 0 if len(_activity_entries(case)) < 2 else con.execute("""
        SELECT coalesce(sum(n), 0) FROM (
            SELECT count(*) AS n FROM sg_ev
            WHERE message_id <> '' AND ts_utc IS NOT NULL
            GROUP BY message_id, event, date_trunc('second', ts_utc), email
            HAVING count(DISTINCT evidence_id) > 1)""").fetchone()[0]
    spans = _rows(con, """SELECT evidence_id, min(ts_utc) AS lo, max(ts_utc) AS hi FROM vk_event
                          WHERE ts_utc IS NOT NULL GROUP BY 1 ORDER BY 1""")
    overlaps = []
    for i, a in enumerate(spans):
        for b in spans[i + 1:]:
            lo, hi = max(a["lo"], b["lo"]), min(a["hi"], b["hi"])
            if lo <= hi:
                overlaps.append({"evidence_ids": [a["evidence_id"], b["evidence_id"]], "from_utc": _iso(lo),
                                 "to_utc": _iso(hi)})
    # Gaps across the whole acquisition: minutes with no send events in any export that can show sends, and time
    # no export asked for. Exports without an event column or without send events cannot show missing sends: the
    # time they cover is reported as not evaluable, never as a gap.
    act = _activity_entries(case)
    entries = {e["evidence_id"]: e for e in act}
    send_ids = [c["evidence_id"] for c in coverage if c["processed_records"]]
    not_eval = []
    if send_ids:
        where, basis = "event = 'processed'", "'processed' (send) events"
        for c in coverage:
            if c["evidence_id"] in send_ids:
                continue
            e = entries[c["evidence_id"]]
            why = ("no event column" if c["processed_records"] is None else "no 'processed' events")
            rs, re_ = _parse_iso(e.get("requested_start")), _parse_iso(e.get("requested_end"))
            if rs and re_:
                frm, to, by = rs, re_, "requested window"
            elif c["all_events_first_utc"]:
                frm = _parse_iso(c["all_events_first_utc"])
                to = _floor_minute(_parse_iso(c["all_events_last_utc"])) + timedelta(minutes=1)
                by = "first and last record"
            else:
                frm = to = by = None
            not_eval.append({"evidence_id": c["evidence_id"], "reason": why, "from_utc": _iso(frm),
                             "to_utc": _iso(to), "bounded_by": by})
    else:
        where, basis = "true", "records of any event type"
    windows = [(_parse_iso(e.get("requested_start")), _parse_iso(e.get("requested_end"))) for e in act]
    span = con.execute(f"SELECT min(ts_utc), max(ts_utc) FROM sg_ev WHERE ts_utc IS NOT NULL AND {where}").fetchone()
    complete_windows = bool(act) and all(s and e for s, e in windows)
    lo = min(s for s, _ in windows) if complete_windows else span[0]
    hi = (max(e for _, e in windows) - timedelta(seconds=1)) if complete_windows else span[1]
    bounded_by = "requested windows" if complete_windows else f"first and last {basis}"
    combined, unrequested = [], []
    if not act:
        check = {"state": "not evaluable", "reason": "no activity export is in the case"}
    elif not (lo and hi):
        check = {"state": "not evaluable", "reason": f"no {basis} with a usable timestamp"}
    else:
        check = {"state": "done", "reason": None}
        combined = _empty_minutes(con, lo, hi, where, [])
        intervals = [(_parse_iso(n["from_utc"]), _parse_iso(n["to_utc"])) for n in not_eval if n["from_utc"]]
        if intervals:
            combined = _subtract(combined, intervals)
    if complete_windows:
        iv = sorted(windows)
        cur_end = iv[0][1]
        for s, e in iv[1:]:
            if s > cur_end:
                unrequested.append({"from_utc": _iso(cur_end), "to_utc": _iso(s),
                                    "minutes": int((s - cur_end).total_seconds() // 60)})
            cur_end = max(cur_end, e)
    return {"exact_duplicates_removed": dup, "dedup": dedup, "identical_records_within_files_kept": int(within),
            "same_event_in_several_files_after_dedup": int(semantic), "time_overlaps": overlaps,
            "combined_span": {"from_utc": _iso(lo), "to_utc": _iso(hi + timedelta(seconds=1)) if hi else None,
                              "bounded_by": bounded_by, "basis": basis},
            "combined_check": check, "not_evaluable_exports": not_eval,
            "combined_empty_minute_ranges": combined, "unrequested_ranges": unrequested}


# ----- summaries ---------------------------------------------------------------------------------------------

def series_span(con, case: Case) -> dict:
    """The span the hourly and minute series are zero-filled over (at most 400 days). Outside it, only units that
    have records are listed, so no record is dropped from a series and no bad timestamp can blow it up."""
    act = _activity_entries(case)
    windows = [(_parse_iso(e.get("requested_start")), _parse_iso(e.get("requested_end"))) for e in act]
    complete = bool(act) and all(s and e for s, e in windows)
    lo_d, hi_d = con.execute("SELECT min(ts_utc), max(ts_utc) FROM sg_ev WHERE ts_utc IS NOT NULL").fetchone()
    cands = []
    if complete:
        ws, we = min(s for s, _ in windows), max(e for _, e in windows) - timedelta(seconds=1)
        if lo_d:
            cands.append((min(ws, lo_d), max(we, hi_d), "the requested windows and the first and last timestamps"))
        cands.append((ws, we, "the requested windows"))
    if lo_d:
        cands.append((lo_d, hi_d, "the first and last timestamps"))
    note = None
    for lo, hi, by in cands:
        if hi - lo <= MAX_SERIES_SPAN:
            if lo_d and (lo > lo_d or hi < hi_d):
                note = (f"The usable timestamps ({_iso(lo_d)} to {_iso(hi_d)}) and the requested windows together "
                        f"span more than 400 days, so the hourly and minute series are zero-filled only over {by} "
                        f"({_iso(lo)} to {_iso(hi)}); outside it they list only hours and minutes that have "
                        f"records. Check for wrong timestamps or a wrongly recorded window.")
            return {"from_utc": _iso(lo), "to_utc": _iso(hi), "bounded_by": by, "note": note, "_lo": lo, "_hi": hi}
    if lo_d:
        # The stretch of at most 400 days that holds the most records (earliest on a tie), from the per-hour counts.
        hours = con.execute("SELECT date_trunc('hour', ts_utc) AS h, count(*) FROM sg_ev WHERE ts_utc IS NOT NULL "
                            "GROUP BY 1 ORDER BY 1").fetchall()
        best, i, run = (0, 0, 0), 0, 0
        for j, (h, n) in enumerate(hours):
            run += n
            while h - hours[i][0] > MAX_SERIES_SPAN - timedelta(hours=1):
                run -= hours[i][1]
                i += 1
            if run > best[0]:
                best = (run, i, j)
        total = sum(n for _, n in hours)
        lo, hi = con.execute("SELECT min(ts_utc), max(ts_utc) FROM sg_ev WHERE ts_utc >= ? AND ts_utc < ?",
                             [hours[best[1]][0], hours[best[2]][0] + timedelta(hours=1)]).fetchone()
        by = f"the stretch of at most 400 days holding the most records ({best[0]:,} of {total:,})"
        note = (f"Usable timestamps run from {_iso(lo_d)} to {_iso(hi_d)}, more than 400 days apart. The hourly and "
                f"minute series are zero-filled only over {by}, {_iso(lo)} to {_iso(hi)}; outside it they list only "
                f"hours and minutes that have records. Check for wrong timestamps.")
        return {"from_utc": _iso(lo), "to_utc": _iso(hi), "bounded_by": by, "note": note, "_lo": lo, "_hi": hi}
    return {"from_utc": None, "to_utc": None, "bounded_by": None, "note": note, "_lo": None, "_hi": None}


def series_sql(unit: str, span: dict, metrics, ev_ok: bool) -> str:
    """Records per unit: zero-filled inside the span, units with records outside it. Event metrics are NULL (not
    zero) when no export has an event column, or when none of the unit's records has one; records_without_event
    counts the unit's records from exports without the column (a count next to such records is a lower bound)."""
    label, fmt = {"hour": ("hour", "%Y-%m-%dT%H:00:00Z"), "minute": ("minute_utc", "%Y-%m-%dT%H:%M:00Z")}[unit]
    cnt = ", ".join(f"count(*) FILTER (WHERE {f}) AS {n}" for n, f in metrics)
    if ev_ok:
        sel = ", ".join(f"CASE WHEN c.records > 0 AND c.records_without_event = c.records THEN NULL "
                        f"ELSE coalesce(c.{n}, 0) END AS {n}" for n, _ in metrics)
    else:
        sel = ", ".join(f"CAST(NULL AS BIGINT) AS {n}" for n, _ in metrics)
    if span["_lo"] is not None:
        g = (f"SELECT unnest(generate_series(date_trunc('{unit}', {_lit(span['_lo'])}), "
             f"date_trunc('{unit}', {_lit(span['_hi'])}), INTERVAL 1 {unit})) AS t")
    else:
        g = "SELECT CAST(NULL AS TIMESTAMP) AS t WHERE false"
    return f"""
        WITH c AS (SELECT date_trunc('{unit}', ts_utc) AS t, count(*) AS records,
                          count(*) FILTER (WHERE event IS NULL) AS records_without_event, {cnt} FROM sg_ev
                   WHERE ts_utc IS NOT NULL GROUP BY 1),
             g AS ({g}),
             a AS (SELECT t FROM g UNION SELECT t FROM c)
        SELECT strftime(a.t, '{fmt}') AS {label}, coalesce(c.records, 0) AS records, {sel},
               coalesce(c.records_without_event, 0) AS records_without_event
        FROM a LEFT JOIN c USING (t) ORDER BY a.t"""


def _daily(hourly: list[dict]) -> list[dict]:
    """Days from the hourly series: the hours' counts added up. An event count is NULL when no export has an event
    column or when none of the day's records has one."""
    out: dict[str, dict] = {}
    for h in hourly:
        d = out.setdefault(h["hour"][:10], {"day": h["hour"][:10]})
        for k, v in h.items():
            if k == "hour":
                continue
            if v is None:
                d.setdefault(k, None)
            else:
                d[k] = (d.get(k) or 0) + v
    for d in out.values():
        if d.get("records") and d.get("records_without_event") == d["records"]:
            d.update({k: None for k in d if k not in ("day", "records", "records_without_event")})
    return list(out.values())


def _inventory(con, sql: str, top: int, times=("first_utc", "last_utc"), na: dict | None = None) -> dict:
    total = con.execute(f"SELECT count(*) FROM ({sql})").fetchone()[0]
    rows = _fix_times(_rows(con, f"{sql} LIMIT {int(top)}"), *times)
    return {"total": total, "rows": rows, "sql": sql, "not_evaluable_columns": na or {}}


def _na(avail: dict, **cols) -> dict:
    """{column: reason} for result columns whose source fields no export has."""
    out = {}
    for col, fields in cols.items():
        fields = (fields,) if isinstance(fields, str) else fields
        if all(avail[f]["state"] == "none" for f in fields):
            out[col] = f"no {' or '.join(fields)} column in the exports"
    return out


def global_summary(con, case: Case, top: int, avail: dict) -> dict:
    t = _rows(con, f"""
        SELECT count(*) AS records,
               count(*) FILTER (WHERE ts_utc IS NULL) AS records_without_time,
               count(*) FILTER (WHERE ts_utc IS NULL AND ts_parsed IS NOT NULL) AS records_with_implausible_time,
               min(ts_utc) AS first_utc, max(ts_utc) AS last_utc,
               count(DISTINCT message_id) FILTER (WHERE message_id <> '') AS messages,
               count(DISTINCT message_id) FILTER (WHERE message_id <> '' AND event = 'processed') AS messages_processed,
               count(*) FILTER (WHERE event = 'processed') AS processed_records,
               count(DISTINCT {REQUEST_KEY}) FILTER (WHERE {REQUEST_KEY} <> '') AS request_keys,
               count(DISTINCT email) FILTER (WHERE email <> '') AS recipients,
               count(DISTINCT email) FILTER (WHERE email <> '' AND event = 'processed') AS recipients_processed,
               count(DISTINCT email) FILTER (WHERE email <> '' AND email_domain IS NULL) AS recipients_without_domain,
               count(*) FILTER (WHERE recv_message_id <> '') AS records_with_recv_message_id,
               count(*) FILTER (WHERE url <> '' AND url_domain IS NULL) AS click_urls_unparsed
        FROM sg_ev""")[0]
    t["first_utc"], t["last_utc"] = _iso(t["first_utc"]), _iso(t["last_utc"])
    t["request_key_basis"] = ("recv_message_id (exact)" if t.pop("records_with_recv_message_id")
                              else "message_id prefix before the first '.' (heuristic)")
    none = {f for f, v in avail.items() if v["state"] == "none"}
    for key, needs in (("messages", ("message_id",)), ("messages_processed", ("message_id", "event")),
                       ("processed_records", ("event",)), ("recipients", ("email",)),
                       ("recipients_processed", ("email", "event")), ("recipients_without_domain", ("email",))):
        if none & set(needs):
            t[key] = None
    if {"message_id", "recv_message_id"} <= none:
        t["request_keys"] = None
    ev_ok = "event" not in none
    events = _rows(con, "SELECT coalesce(event, '(no event column)') AS event, count(*) AS records FROM sg_ev "
                        "GROUP BY 1 ORDER BY 2 DESC, 1")
    cite = {}
    for label, order in (("first_processed", "ASC"), ("last_processed", "DESC")):
        r = _rows(con, f"""SELECT ts_utc, evidence_id, ordinal, record_id, ts_raw, originating_ip, message_id
                            FROM sg_ev WHERE event = 'processed' AND ts_utc IS NOT NULL
                            ORDER BY ts_utc {order}, evidence_id {order}, ordinal {order} LIMIT 1""")
        if r:
            r[0]["ts_utc"] = _iso(r[0]["ts_utc"])
            cite[label] = r[0]
    span = series_span(con, case)
    hourly = _rows(con, series_sql("hour", span, HOURLY_METRICS, ev_ok))
    daily = _daily(hourly)
    series = {k: v for k, v in span.items() if not k.startswith("_")}
    series.update(hours=len(hourly), days=len(daily),
                  shown="hour" if len(hourly) <= HOURLY_SHOWN else "day",
                  not_evaluable_columns=_na(avail, **{n: "event" for n, _ in MINUTE_METRICS}))
    peak = _rows(con, """SELECT date_trunc('minute', ts_utc) AS minute, count(*) AS processed FROM sg_ev
                         WHERE event = 'processed' AND ts_utc IS NOT NULL GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1""")
    if peak:
        peak[0]["minute"] = _iso(peak[0]["minute"])
    minute_sql = series_sql("minute", span, MINUTE_METRICS, ev_ok)

    # An event-based count per row: NULL when no export has an event column, or when none of the row's records has
    # one; with records_without_event next to it, a count from a row that also holds such records is a lower bound.
    def m(cond: str, name: str) -> str:
        if not ev_ok:
            return f"CAST(NULL AS BIGINT) AS {name}"
        return (f"CASE WHEN count(*) FILTER (WHERE event IS NULL) = count(*) THEN NULL "
                f"ELSE count(*) FILTER (WHERE {cond}) END AS {name}")

    rwe = "count(*) FILTER (WHERE event IS NULL) AS records_without_event"

    def d(expr: str, name: str, *fields) -> str:
        ok = all(f not in none for f in fields) if fields else True
        return f"{expr} AS {name}" if ok else f"CAST(NULL AS BIGINT) AS {name}"

    req_ok = not ({"message_id", "recv_message_id"} <= none)
    inv = {
        "originating_ips": _inventory(con, f"""
            SELECT originating_ip AS ip, {m("event = 'processed'", "processed")}, count(*) AS records, {rwe},
                   {d("count(DISTINCT message_id) FILTER (WHERE message_id <> '')", "messages", "message_id")},
                   {(f"count(DISTINCT {REQUEST_KEY}) FILTER (WHERE {REQUEST_KEY} <> '')" if req_ok else
                     "CAST(NULL AS BIGINT)")} AS request_keys,
                   {d("count(DISTINCT api_key_id) FILTER (WHERE api_key_id <> '')", "api_keys", "api_key_id")},
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM sg_ev WHERE originating_ip <> '' GROUP BY 1
            ORDER BY processed DESC NULLS LAST, records DESC, ip""", top,
                                      na=_na(avail, processed="event", messages="message_id",
                                             request_keys=("message_id", "recv_message_id"), api_keys="api_key_id")),
        "api_keys": _inventory(con, f"""
            SELECT api_key_id, {m("event = 'processed'", "processed")}, count(*) AS records, {rwe},
                   {d("count(DISTINCT originating_ip) FILTER (WHERE originating_ip <> '')", "originating_ips",
                      "originating_ip")},
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM sg_ev WHERE api_key_id <> '' GROUP BY 1
            ORDER BY processed DESC NULLS LAST, records DESC, api_key_id""", top,
                               na=_na(avail, processed="event", originating_ips="originating_ip")),
        # A From address equal to the record's own recipient is withheld; one that is a recipient address anywhere
        # in the case is shown as '<recipient address>@domain' (several such addresses in one domain share a row,
        # counted in 'addresses'); the restricted export lists them. Display names are not shown for either. A local
        # part that is a recipient's mailbox name (vk_from_map.lp_masked) is shown as '<rcpt-mailbox>@domain', and
        # recipient mailbox names in display names are masked.
        "senders": _inventory(con, f"""
            SELECT sender AS from_addr, count(DISTINCT addr) FILTER (WHERE addr <> '') AS addresses,
                   CASE WHEN sender = '{WITHHELD}' OR starts_with(sender, '{RCPT_MASK}') THEN NULL
                        ELSE count(DISTINCT display_name) FILTER (WHERE display_name <> '') END AS display_names,
                   CASE WHEN sender <> '{WITHHELD}' AND NOT starts_with(sender, '{RCPT_MASK}')
                             AND count(DISTINCT display_name) FILTER (WHERE display_name <> '') = 1
                        THEN max(display_name) FILTER (WHERE display_name <> '') END AS display_name,
                   {m("event = 'processed'", "processed")}, count(*) AS records, {rwe},
                   {d("count(DISTINCT vk_redact(subject))", "subjects", "subject")},
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM (SELECT e.event, e.subject, e.ts_utc, f.addr,
                         vk_mask_tok(f.display_name, r.lp, '{MBOX}') AS display_name,
                         CASE WHEN f.addr = '' THEN vk_mask_tok(f.sender, r.lp, '{MBOX}')
                              WHEN r.bkey = f.bkey THEN '{WITHHELD}'
                              WHEN f.is_recipient THEN '{RCPT_MASK}@' || split_part(f.addr, '@', 2)
                              WHEN f.lp_masked THEN '{MBOX}@' || split_part(f.addr, '@', 2)
                              ELSE f.sender END AS sender
                  FROM sg_ev e JOIN vk_from_map f USING (from_addr) LEFT JOIN vk_rcpt_norm r USING (email))
            GROUP BY 1 ORDER BY processed DESC NULLS LAST, records DESC, from_addr""", top,
                              na=_na(avail, processed="event", subjects="subject")),
        # The record's own recipient mailbox name (local part) in its subject is replaced with <rcpt-mailbox> whatever
        # the name (a role word such as 'info', a first name such as 'mark', one or two letters) and whatever stands
        # around it, so personalised subjects never spell out recipients.
        "subjects": _inventory(con, f"""
            WITH x AS (
                SELECT subject, coalesce(r.lp, '') AS lp,
                       count(*) FILTER (WHERE event = 'processed') AS processed, count(*) AS records,
                       count(*) FILTER (WHERE event IS NULL) AS records_without_event,
                       min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
                FROM sg_ev LEFT JOIN vk_rcpt_norm r USING (email) WHERE subject <> '' GROUP BY 1, 2)
            SELECT vk_mask_alt(vk_mask_tok(s.redacted, x.lp, '{MBOX}'), s.alt, '{MBOX}') AS subject,
                   {("CASE WHEN sum(x.records_without_event) = sum(x.records) THEN NULL ELSE sum(x.processed) END"
                     if ev_ok else "CAST(NULL AS BIGINT)")} AS processed,
                   sum(x.records) AS records, sum(x.records_without_event) AS records_without_event,
                   min(x.first_utc) AS first_utc, max(x.last_utc) AS last_utc
            FROM x JOIN vk_subject s USING (subject)
            GROUP BY 1 ORDER BY processed DESC NULLS LAST, records DESC, subject""",
                               top, na=_na(avail, processed="event")),
        # Link hosts that spell out the clicking recipient (or another recipient) are shown masked (vk_click).
        "link_domains": _inventory(con, f"""
            SELECT coalesce(c.masked, m.ascii, e.url_domain) AS url_domain,
                   CASE WHEN c.masked IS NULL THEN coalesce(max(k.unicode), '') ELSE '' END AS url_domain_unicode,
                   CASE WHEN c.masked IS NULL THEN coalesce(max(k.flags), '')
                        ELSE 'recipient details masked' END AS idn_flags,
                   count(DISTINCT e.url_domain) AS raw_forms,
                   count(*) AS clicks,
                   {d("count(DISTINCT e.email) FILTER (WHERE e.email <> '')", "recipients", "email")},
                   min(e.ts_utc) AS first_utc, max(e.ts_utc) AS last_utc
            FROM sg_ev e JOIN vk_click c USING (evidence_id, ordinal)
                 LEFT JOIN vk_link_map m ON m.url_domain = e.url_domain AND c.masked IS NULL
                 LEFT JOIN vk_link_key k ON k.ascii = coalesce(m.ascii, e.url_domain) AND c.masked IS NULL
            GROUP BY 1, c.masked IS NULL ORDER BY clicks DESC, 1""", top, na=_na(avail, recipients="email")),
        "recipient_domains": _inventory(con, f"""
            SELECT coalesce(email_domain, '{NO_DOMAIN}') AS domain, count(DISTINCT email) AS recipients,
                   {m("event = 'processed'", "processed")}, {m("event = 'delivered'", "delivered")},
                   {m("event IN ('bounce', 'blocked')", "bounced_or_blocked")}, {m("event = 'dropped'", "dropped")},
                   {m("event = 'deferred'", "deferred")}, {m("event = 'spamreport'", "spam_reports")},
                   count(*) AS records, {rwe}
            FROM sg_ev WHERE email <> '' GROUP BY 1
            ORDER BY processed DESC NULLS LAST, recipients DESC, domain""", top, times=(),
                                        na=_na(avail, **{c: "event" for c in (
                                            "processed", "delivered", "bounced_or_blocked", "dropped", "deferred",
                                            "spam_reports")})),
        # Reasons with the record's own recipient mailbox name masked, as in subjects.
        "reasons": _inventory(con, f"""
            WITH x AS (
                SELECT coalesce(e.event, '(no event column)') AS event, e.reason, coalesce(r.lp, '') AS lp,
                       count(*) AS records
                FROM sg_ev e LEFT JOIN vk_rcpt_norm r USING (email) WHERE e.reason <> '' GROUP BY 1, 2, 3)
            SELECT x.event, vk_mask_tok(v.redacted, x.lp, '{MBOX}') AS reason, sum(x.records) AS records
            FROM x JOIN vk_reason v USING (reason)
            GROUP BY 1, 2 ORDER BY records DESC, event, reason""", top, times=()),
        "outbound_ips": _inventory(con, """
            SELECT outbound_ip AS ip, coalesce(outbound_ip_type, '') AS ip_type, count(*) AS records,
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM sg_ev WHERE outbound_ip <> '' GROUP BY 1, 2 ORDER BY records DESC, ip, ip_type""", top),
    }
    for r in inv["originating_ips"]["rows"]:
        r["ip_class"] = ip_class(r["ip"])
    per_request = _rows(con, f"""
        SELECT count(*) AS request_keys, min(n) AS min, quantile_disc(n, 0.5) AS median,
               quantile_disc(n, 0.9) AS p90, max(n) AS max
        FROM (SELECT {REQUEST_KEY} AS k, count(DISTINCT email) AS n FROM sg_ev
              WHERE event = 'processed' AND email <> '' AND {REQUEST_KEY} <> '' GROUP BY 1)""")[0]
    implausible_sql = """
        SELECT evidence_id, ordinal AS parsed_record, record_id, ts_raw,
               strftime(ts_parsed, '%Y-%m-%dT%H:%M:%SZ') AS read_as_utc
        FROM vk_event WHERE ts_parsed IS NOT NULL AND ts_utc IS NULL ORDER BY evidence_id, ordinal"""
    return {"totals": t, "events": events, "citations": cite, "series": series, "hourly": hourly, "daily": daily,
            "minute_sql": minute_sql, "implausible_sql": implausible_sql,
            "peak_processed_minute": peak[0] if peak else None, "inventories": inv,
            "recipients_per_request": per_request, "top": top, "field_availability": avail}


def reconcile_stats(con, case: Case, avail: dict, coverage: list[dict]) -> dict | None:
    sts = _stats_entries(case)
    if not sts:
        return None
    by_id = {e["evidence_id"]: e for e in sts}
    daily_ids = [e["evidence_id"] for e in sts if (e.get("aggregated_by") or "day") == "day"]
    notes = [
        "Stats count messages per day; activity rows are events, so the comparison counts distinct message_id "
        "values with a 'processed' event per UTC day.",
        "SendGrid does not document the time zone of the Stats API's day boundaries; a shift of hours between the "
        "two day definitions moves counts between adjacent days.",
        "A positive delta means the stats saw more messages than the exports hold. Candidate causes: export cap or "
        "slicing gaps, activity retention expiry, subusers or regions not exported, or a scope mismatch with the "
        "stats query. This tool does not choose between them.",
    ]
    skipped = [e["evidence_id"] for e in sts if e["evidence_id"] not in daily_ids]
    if skipped:
        notes.append(f"Evidence {', '.join(map(str, skipped))} {'holds' if len(skipped) == 1 else 'hold'} weekly "
                     f"or monthly buckets (intaken with --aggregated-by week or month) and "
                     f"{'is' if len(skipped) == 1 else 'are'} not compared with daily activity.")
    for e in sts:
        if e["evidence_id"] not in daily_ids:
            continue
        if e.get("date_steps_days") and min(e["date_steps_days"]) >= 7:
            notes.append(f"Evidence {e['evidence_id']}: dates are {min(e['date_steps_days'])} or more days apart; "
                         f"the file may hold weekly or monthly buckets although it was intaken as daily.")
        elif e.get("days") == 1:
            notes.append(f"Evidence {e['evidence_id']} holds a single date. If it was pulled with aggregated_by=week "
                         f"or month, its values cover more than that day and the comparison above is wrong; intake "
                         f"it in a new case with --aggregated-by.")
        if e.get("stats_repeated_values"):
            notes.append(f"Evidence {e['evidence_id']}: {e['stats_repeated_values']} value(s) repeat a day, scope "
                         f"and metric inside the file (for example concatenated pulls). Repeats are never added "
                         f"together: the highest value is used, and differing values held in the store are listed "
                         f"as conflicts.")
    if not daily_ids:
        return {"rows": [], "conflicts": [], "notes": notes + [
            "No statistics file with daily values was ingested, so nothing was compared with the exports."]}
    if not con.execute(f"SELECT count(*) FROM vk_stats WHERE evidence_id IN ({','.join(map(str, daily_ids))})"
                       ).fetchone()[0]:
        return {"rows": [], "conflicts": [], "notes": notes + [
            "The daily statistics files hold no values (empty response or wrong date range)."]}
    # Every stored value, never summed: repeats inside one file and pulls in several files are alternatives.
    stored = _rows(con, f"""
        SELECT evidence_id, day, scope_type, scope_name, metric, value FROM vk_stats
        WHERE evidence_id IN ({','.join(map(str, daily_ids))})
        ORDER BY day, scope_type, scope_name, metric, evidence_id, value""")
    chosen: dict = {}
    for r in stored:
        k = (r["day"], r["scope_type"], r["scope_name"], r["metric"])
        vals = chosen.setdefault(k, [])
        if (r["value"], r["evidence_id"]) not in vals:
            vals.append((r["value"], r["evidence_id"]))
    # Repeats inside one file: the intake stores the highest and lists every value read in the manifest.
    keys = {(str(k[0]), k[1], k[2] or "", k[3]): k for k in chosen}
    for e in sts:
        if e["evidence_id"] not in daily_ids:
            continue
        for rep in e.get("stats_repeats") or []:
            st, _, sn = rep["scope"].partition(":")
            k = keys.get((rep["day"], st, sn, rep["metric"]))
            if k is None:
                continue
            for v in rep["values"]:
                if (v, e["evidence_id"]) not in chosen[k]:
                    chosen[k].append((v, e["evidence_id"]))
            chosen[k].sort()
    conflicts = []
    for k, vals in chosen.items():
        if len({v for v, _ in vals}) > 1:
            conflicts.append({"day": str(k[0]), "scope": k[1] + (f":{k[2]}" if k[2] else ""), "metric": k[3],
                              "values": [{"value": v, "evidence_id": i,
                                          "collected_utc": by_id[i].get("collected_utc")} for v, i in vals]})
    if conflicts:
        notes.append("Some day, scope and metric values differ between statistics files or repeat inside one file "
                     "(for example a pull made before the day ended). The highest value is used; the alternatives "
                     "are listed as conflicts.")
    act = _activity_entries(case)
    ev_state, mid_state = avail["event"]["state"], avail["message_id"]["state"]
    cov = {c["evidence_id"]: c for c in coverage}
    # Exports whose sends cannot be counted as messages: no event column, no message_id column, or no sends at all.
    uncountable = {}
    for e in act:
        cmap = e.get("column_map", {})
        if "event" not in cmap:
            uncountable[e["evidence_id"]] = "no event column"
        elif "message_id" not in cmap:
            uncountable[e["evidence_id"]] = "no message_id column"
        elif not (cov.get(e["evidence_id"]) or {}).get("processed_records"):
            uncountable[e["evidence_id"]] = "no 'processed' events"
    if uncountable and ev_state != "none" and mid_state != "none":
        notes.append("Not counted as sent messages: " + "; ".join(f"evidence {i} ({why})"
                                                                   for i, why in sorted(uncountable.items()))
                     + ". On days where they hold records the exports' figure is a lower bound and the delta an "
                       "upper bound.")
    has_subuser = avail.get("subuser", {}).get("state") != "none" and con.execute(
        "SELECT count(*) FROM sg_ev WHERE subuser <> ''").fetchone()[0] > 0
    if has_subuser and avail["subuser"]["state"] == "some":
        notes.append(f"Evidence {', '.join(map(str, avail['subuser']['missing_in']))}: no subuser column; their "
                     f"records cannot be attributed to a subuser, so subuser rows count only exports with the column "
                     f"and are lower bounds.")
    per_day = {r["day"]: r for r in _rows(con, """
        SELECT CAST(ts_utc AS DATE) AS day,
               count(DISTINCT message_id) FILTER (WHERE event = 'processed' AND message_id <> '') AS messages,
               count(DISTINCT date_trunc('minute', ts_utc)) FILTER (WHERE event = 'processed') AS minutes,
               count(*) FILTER (WHERE event = 'processed') AS processed_records,
               count(*) FILTER (WHERE event = 'processed' AND coalesce(message_id, '') = '') AS processed_without_id
        FROM sg_ev WHERE ts_utc IS NOT NULL GROUP BY 1""")}
    day_ids: dict = {}
    for r in _rows(con, "SELECT DISTINCT CAST(ts_utc AS DATE) AS day, evidence_id FROM sg_ev "
                        "WHERE ts_utc IS NOT NULL ORDER BY 1, 2"):
        day_ids.setdefault(r["day"], []).append(r["evidence_id"])
    sub_rows = {}
    if has_subuser and any(k[1] == "subuser" for k in chosen):
        sub_rows = {(r["day"], r["subuser"]): r for r in _rows(con, """
            SELECT CAST(ts_utc AS DATE) AS day, subuser,
                   count(DISTINCT message_id) FILTER (WHERE event = 'processed' AND message_id <> '') AS messages
            FROM sg_ev WHERE ts_utc IS NOT NULL AND subuser <> '' GROUP BY 1, 2""")}
    rows = []
    scopes = sorted({(k[0], k[1], k[2]) for k in chosen})
    for day, stype, sname in scopes:
        def val(metric):
            vals = chosen.get((day, stype, sname, metric))
            return max(v for v, _ in vals) if vals else None
        row = {"day": str(day), "scope": stype + (f":{sname}" if sname else ""),
               "stats_processed": val("processed"), "stats_requests": val("requests"),
               "stats_delivered": val("delivered")}
        pd = per_day.get(day) or {}
        if ev_state == "none":
            row.update(activity_processed_messages=None, comparison=f"not evaluable: {NO_EVENT}")
        elif mid_state == "none":
            row.update(activity_processed_messages=None, activity_processed_records=pd.get("processed_records", 0),
                       comparison="not evaluable: no message_id column in the exports, so messages cannot be "
                                  "counted (the exports hold "
                                  f"{pd.get('processed_records', 0):,} 'processed' records on this day)")
        elif stype == "global":
            row["activity_processed_messages"] = pd.get("messages", 0)
            mins = pd.get("minutes", 0)
            row["activity_minutes_with_sends"] = mins
            limits = [f"evidence {i} ({uncountable[i]})" for i in day_ids.get(day, []) if i in uncountable]
            without_id = pd.get("processed_without_id", 0)
            if without_id:
                limits.append(f"{without_id:,} 'processed' record(s) without a message_id")
            row["activity_count_is"] = "lower bound" if limits else "exact"
            text = f"exports have send events in {mins:,} of 1,440 minutes of this UTC day"
            row["comparison"] = (f"lower bound, not counted: {'; '.join(limits)}. " + text[0].upper() + text[1:]
                                 if limits else text)
        elif stype == "subuser" and has_subuser:
            a = sub_rows.get((day, sname))
            row["activity_processed_messages"] = a["messages"] if a else 0
            lower = avail["subuser"]["state"] == "some" or any(i in uncountable for i in day_ids.get(day, []))
            row["activity_count_is"] = "lower bound" if lower else "exact"
            row["comparison"] = "activity filtered to this subuser" + (" (lower bound)" if lower else "")
        else:
            row.update(activity_processed_messages=None,
                       comparison=f"not comparable: the activity exports are not split by {stype}")
        if row.get("activity_processed_messages") is not None and row["stats_processed"] is not None:
            row["processed_delta"] = row["stats_processed"] - row["activity_processed_messages"]
        rows.append(row)
    return {"rows": rows, "conflicts": conflicts, "notes": notes}


def headline(case: Case, coverage: list[dict], cross: dict, summary: dict, rec: dict | None) -> list[dict]:
    """The 'Read this first' list: [{"text", "attention"}]. Attention items make the report command exit 1."""
    out = []

    def add(text: str, attention: bool = True) -> None:
        out.append({"text": text, "attention": attention})
    act = _activity_entries(case)
    if not act:
        add("No activity export has been parsed in this case, so there is nothing to analyse. Intake the Email "
            "Activity CSV exports with --source sendgrid-activity-csv.")
    elif not summary["totals"]["records"]:
        add("The activity exports hold no records, so every count below is empty, not zero activity.")
    for e in case.evidence:
        if e.get("role") in ("member-not-parsed", "member-skipped", "member-duplicate"):
            add(f"Evidence {e['evidence_id']} ({e['path']}) was not parsed: {e.get('reason')}.",
                e.get("role") != "member-duplicate")
    for c in coverage:
        for f in c["findings"]:
            add(f"Evidence {c['evidence_id']}: {f}")
    check = cross["combined_check"]
    if act and check["state"] != "done":
        add(f"The cross-export check for missing slices was not run ({check['state']}): {check['reason']}. Time "
            f"missing between the exports is therefore not detected.")
    gaps = cross["combined_empty_minute_ranges"]
    if gaps:
        span = cross["combined_span"]
        mins = sum(g["minutes"] for g in gaps)
        longest = max(gaps, key=lambda g: g["minutes"])
        add(f"Across all exports, {mins:,} minute(s) between {span['from_utc']} and {span['to_utc']} (bounded by the "
            f"{span['bounded_by']}) have no {span['basis']}, in {len(gaps):,} gap(s); the longest is "
            f"{longest['from_utc']} to {longest['to_utc']} ({longest['minutes']:,} min). Missing slices show up "
            f"here.")
    for n in cross["not_evaluable_exports"]:
        where = (f" between {n['from_utc']} and {n['to_utc']} (its {n['bounded_by']})" if n["from_utc"]
                 else "; it has no usable timestamps")
        add(f"Evidence {n['evidence_id']} has {n['reason']}, so whether sends are missing in the time it covers is "
            f"not evaluable{where}. That time is not reported as a gap.")
    if cross["unrequested_ranges"]:
        add(f"{len(cross['unrequested_ranges']):,} stretch(es) of time fall between the requested windows and were "
            f"never exported (listed in §3).")
    removed = sum(d["records"] for d in cross["exact_duplicates_removed"])
    if removed:
        how = (" They were matched on the fields all exports share, with times to the second, because the exports "
               "have different column layouts (§3)." if cross["dedup"]["basis"] == "canonical" else "")
        add(f"{removed:,} record(s) appear in more than one export (overlapping slices) and are counted once.{how}",
            False)
    if cross["same_event_in_several_files_after_dedup"]:
        add(f"{cross['same_event_in_several_files_after_dedup']:,} record(s) describe the same message, event, time "
            f"(to the second) and recipient in several exports but were not matched as duplicates "
            f"({cross['dedup']['note']}); record counts may include both copies.")
    if summary["series"]["note"]:
        add(summary["series"]["note"])
    if summary["totals"]["click_urls_unparsed"]:
        add(f"{summary['totals']['click_urls_unparsed']:,} click record(s) have a URL whose host could not be read; "
            f"they are missing from the link-domain table.")
    if summary["totals"].get("recipients_without_domain"):
        add(f"{summary['totals']['recipients_without_domain']:,} recipient value(s) have no readable domain; the "
            f"recipient-domain table counts them in the row {NO_DOMAIN}.", False)
    if rec:
        for r in rec["rows"]:
            if r["scope"] == "global" and r.get("processed_delta") is not None and r["stats_processed"]:
                share = r["activity_processed_messages"] / r["stats_processed"] * 100
                lower = r.get("activity_count_is") == "lower bound"
                add(f"SendGrid statistics: {r['stats_processed']:,} messages processed on {r['day']}; the exports "
                    f"hold {'at least ' if lower else ''}{r['activity_processed_messages']:,} ({share:.1f}%)"
                    + (" (some exports' sends cannot be counted, §10)." if lower else "."),
                    lower or r["processed_delta"] != 0)
            elif r["scope"] == "global" and r["stats_processed"] and r["comparison"].startswith("not evaluable"):
                add(f"SendGrid statistics: {r['stats_processed']:,} messages processed on {r['day']}; the exports "
                    f"cannot be compared ({r['comparison']}).")
        if rec["conflicts"]:
            add(f"{len(rec['conflicts']):,} statistics value(s) differ between Stats API pulls (§10).")
    return out


def cannot_see(case: Case, coverage: list[dict], cross: dict, summary: dict, avail: dict) -> list[str]:
    out = [
        "Calls to the SendGrid API that do not send mail (API key validation such as GET /v3/scopes, key creation "
        "or deletion, contact exports, settings changes) do not appear in message activity. SendGrid's support "
        "material says key audit records need higher-tier plans; ask SendGrid support for them.",
        "Who created, used or revoked an API key, and from where, beyond the originating IP recorded on send "
        "events.",
        "Events for messages or time ranges outside the exported windows, and events that arrived after each "
        "export was made.",
        "Whether delivered mail reached inboxes or was filtered by the receiving provider; 'delivered' means the "
        "receiving server accepted it.",
        "Activity that has aged out of SendGrid's Email Activity retention (3 days on Essentials, 7 on Pro, 30 "
        "with the history add-on, per third-party material) unless it was exported in time.",
    ]
    key_states = [f["fields"]["api_key_id"] for c in coverage for f in c["field_population"]]
    if avail["api_key_id"]["state"] == "none" or (key_states and all(
            s["state"] == "not_in_export" or s.get("populated", 0) == 0 for s in key_states)):
        out.append("Which API key sent each message: api_key_id is absent or empty in every exported record. Any "
                   "attribution to a key rests on the filter used to make each export (recorded in §2 and §3), "
                   "not on the rows.")
    for f in ("originating_ip", "event", "email", "message_id"):
        if avail[f]["state"] == "none":
            out.append(f"Anything that needs the {f} field: no export has such a column.")
        elif avail[f]["state"] == "some":
            out.append(f"The {f} field for evidence {', '.join(map(str, avail[f]['missing_in']))}, whose exports "
                       f"have no such column.")
    for n in cross["not_evaluable_exports"]:
        out.append(f"Whether sends are missing in the time covered by evidence {n['evidence_id']} ({n['reason']}).")
    for c in coverage:
        if c["cap"]:
            out.append(f"Evidence {c['evidence_id']}: the records beyond the export cap.")
        if c["records_rejected"]:
            out.append(f"Evidence {c['evidence_id']}: {c['records_rejected']:,} record(s) that could not be parsed.")
        if c["lines_unaccounted"]:
            out.append(f"Evidence {c['evidence_id']}: records hidden in {c['lines_unaccounted']:,} unaccounted "
                       f"line(s).")
        if c["ts_implausible"]:
            out.append(f"Evidence {c['evidence_id']}: when the {c['ts_implausible']:,} record(s) with an implausible "
                       f"timestamp happened.")
    for e in case.evidence:
        if e.get("role") in ("member-not-parsed", "member-skipped"):
            out.append(f"Evidence {e['evidence_id']}: the content of {e['path']} (not parsed).")
    if summary["totals"]["click_urls_unparsed"]:
        out.append("The destination of click records whose URL host could not be read.")
    if summary["totals"].get("recipients_without_domain"):
        out.append(f"The domain of {summary['totals']['recipients_without_domain']:,} recipient value(s) that have "
                   f"none readable.")
    return out


REJECT_LINES_PARSER = ("CSV line as DuckDB's reader counts lines (the header is line 1 and a record whose quoted "
                       "values span several lines counts as one line, so the number can be lower than the physical "
                       "line in the file when earlier records contain line breaks)")


def reject_line_numbering(entry: dict) -> str:
    """What sg_reject.line means for an export. An intake that stores physical lines says so in the manifest
    (reject_line_numbers); one that does not say stored the CSV reader's line count."""
    return entry.get("reject_line_numbers") or REJECT_LINES_PARSER


def analyze(case: Case, con, top: int = 25) -> dict:
    dedup = prepare(case, con)
    avail = field_availability(case)
    coverage = [file_coverage(con, e) for e in _activity_entries(case)]
    cross = cross_file(con, case, coverage, dedup)
    summary = global_summary(con, case, top, avail)
    rec = reconcile_stats(con, case, avail, coverage)
    items = headline(case, coverage, cross, summary, rec)
    tg = None
    if _activity_entries(case):
        from valkyrie_ir.sendgrid import targeting
        targeting.build(con, avail)
        tg = targeting.analyze(con, avail, top)
    return {
        "case_id": case.data["case_id"],
        "evidence": case.evidence,
        "coverage": coverage,
        "cross_file": cross,
        "summary": summary,
        "reconciliation": rec,
        "targeting": tg,
        "headline": [i["text"] for i in items],
        "headline_items": items,
        "attention": any(i["attention"] for i in items) or not summary["totals"]["records"],
        "cannot_see": cannot_see(case, coverage, cross, summary, avail),
        "has_activity": bool(summary["totals"]["records"]),
    }
