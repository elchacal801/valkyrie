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
import math
import re
import unicodedata
from datetime import datetime, timedelta, timezone

from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.sendgrid import privacy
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
                    "(?:\\s*(?:\\.|[\\(\\[\\{]\\s*(?:dot|\\.)\\s*[\\)\\]\\}])\\s*[a-z0-9-]+)+")
WITHHELD = "<withheld: same address as the recipient>"
# The local part of a From address that is also a recipient address in the case: shown as '<recipient address>@domain'.
RCPT_MASK = "<recipient address>"
# The boundaries a recipient domain (or organisation name) is replaced within a subject template: the characters on
# either side are not ASCII letters or digits. Groups 1 and 2 are kept (SQL literal bodies).
MASK_BEFORE = "(^|[^a-z0-9])"
MASK_AFTER = "($|[^a-z0-9])"
MBOX = privacy.MBOX
# An e-mail-like token in raw text (before normalisation), for display names.
_RAW_EMAIL_TOKEN = re.compile(r"[^\s<>()\[\]\"',;:]*(?:[@＠﹫]|%40)[^\s<>()\[\]\"',;:]+")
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


def _parse_iso_us(s: str | None) -> datetime | None:
    """An ISO time as _iso writes it, with its fraction of a second kept."""
    if not s:
        return None
    s = s.rstrip("Z")
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f" if "." in s else "%Y-%m-%dT%H:%M:%S")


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


CORE_FIELDS = ("event", "message_id", "email")
OTHER_FIELDS = tuple(f for f in DEDUP_FIELDS if f not in CORE_FIELDS)
# Timestamp precision as a rank (finest first) and the length of its unit in microseconds.
PREC_RANK = ("CASE {c} WHEN 'subsecond' THEN 0 WHEN 'ms' THEN 1 WHEN 's' THEN 2 WHEN 'minute' THEN 3 "
             "WHEN 'hour' THEN 4 WHEN 'day' THEN 5 ELSE 6 END")
PREC_UNIT_US = "[1, 1000, 1000000, 60000000, 3600000000, 86400000000, 0][{r} + 1]"
NO_TIME = "TIMESTAMP '0001-01-01 00:00:00'"   # the second key of a record whose timestamp could not be parsed
# The order in which the copy kept for citation is chosen: finest timestamp, most filled fields, lowest file SHA-256
# (as a rank), then the record itself.
SET_RANK = "(prec, -filled, sha_rank, evidence_id, ordinal)"


def _match_classes(case: Case) -> list[dict]:
    """Per activity export: whether it is matched on canonical fields (it has an event and a recipient column; the
    intake requires a timestamp), whether it has a message_id column, the DEDUP_FIELDS it has, and the rank of its
    SHA-256 among the exports (a tie-break that does not depend on the intake order)."""
    act = _activity_entries(case)
    order = sorted(act, key=lambda e: (e.get("sha256") or "", e["evidence_id"]))
    rank = {e["evidence_id"]: i for i, e in enumerate(order)}
    out = []
    for e in act:
        cm = e.get("column_map") or {}
        out.append({"evidence_id": e["evidence_id"], "canonical": all(f in cm for f in ("ts", "event", "email")),
                    "has_mid": "message_id" in cm, "cols": [f for f in DEDUP_FIELDS if f in cm],
                    "sha_rank": rank[e["evidence_id"]]})
    return out


def dedup_basis(case: Case) -> dict:
    """How records repeated across exports are matched (see _dedup).

    With one export there is nothing to match. Exports that have an event and a recipient (email) column are
    matched on message ID, event, recipient and time to the second, and on every other field any of them has, where
    an empty value or a column an export does not have is not a difference; an export without a message_id column
    takes the message ID of the one matching copy in another export. Exports without an event or a recipient column
    are matched only on records identical in every field (same column names and values)."""
    act = _activity_entries(case)
    cls = _match_classes(case)
    if len(act) <= 1:
        return {"basis": "verbatim", "fields": None, "core": None, "exports": [],
                "note": "records identical in every field (same column names and values) are matched"}
    canon = [c for c in cls if c["canonical"]]
    verb = [c for c in cls if not c["canonical"]]
    ids = lambda xs: ", ".join(str(c["evidence_id"]) for c in xs)   # noqa: E731
    if len(canon) < 2:
        missing = [f for f in ("event", "email") if any(f not in (e.get("column_map") or {}) for e in act)]
        return {"basis": "verbatim", "fields": None, "core": None,
                "exports": [{"evidence_id": c["evidence_id"], "matched_on": "identical records"} for c in cls],
                "note": f"not every export has a column for {' and '.join(missing)}, so only records identical in "
                        f"every field (same column names and values) are matched; copies of one event that differ "
                        f"in any field are counted more than once (section 1 gives how many records that can "
                        f"concern)"}
    fields = [f for f in DEDUP_FIELDS if any(f in c["cols"] for c in canon)]
    other = [f for f in fields if f not in CORE_FIELDS]
    no_mid = [c for c in canon if not c["has_mid"]]
    note = (f"a record is matched on event, message_id, email and its time truncated to the second, and on the other "
            f"fields any export has ({', '.join(other) or 'none'}): a field one copy leaves empty, or whose column its "
            f"export does not have, is not a difference, as long as the copies of that message, event, recipient and "
            f"second hold no two different values in it. The analysed record takes each field from the copy that "
            f"fills it. A copy timed to the whole second with no copy in that second is matched with one up to half "
            f"a second earlier (a time rounded to the second instead of truncated)")
    if no_mid:
        note += (f". Evidence {ids(no_mid)} {'has' if len(no_mid) == 1 else 'have'} no message_id column: a record "
                 f"there takes the message ID of the copies in another export with the same event, recipient and "
                 f"second whose other fields agree, when they name one message (section 1 counts the records "
                 f"that could not be matched)")
    if verb:
        note += (f". Evidence {ids(verb)} {'has' if len(verb) == 1 else 'have'} no event or recipient column: "
                 f"{'its' if len(verb) == 1 else 'their'} records are matched only with identical records (same "
                 f"column names and values)")
    exports = []
    for c in cls:
        exports.append({"evidence_id": c["evidence_id"], "matched_on": (
            "identical records" if not c["canonical"] else
            "event, recipient and time; message ID from the matching copy" if not c["has_mid"] else
            "message ID, event, recipient and time")})
    return {"basis": "canonical", "fields": fields + ["ts (to the second)"],
            "core": list(CORE_FIELDS) + ["ts (to the second)"], "exports": exports, "note": note}


def _compat(a: str, b: str, fields) -> str:
    """SQL: the records ``a`` and ``b`` hold no two different filled values in ``fields`` (v_ columns)."""
    return " AND ".join(f"({a}.v_{f} = {b}.v_{f} OR {a}.v_{f} = '' OR {b}.v_{f} = '')" for f in fields) or "true"


def _dedup(case: Case, con, dedup: dict) -> None:
    """Match the copies of one record across exports. Builds vk_dup (evidence_id, ordinal, dup_of_evidence_id: the
    copies left out), vk_keep (evidence_id, ordinal, evs: the exports holding a copy, minprec: the finest timestamp
    precision among the copies, as PREC_RANK) and sg_ev, the analysed records, each with every field merged from its
    copies.

    Canonical matching, between exports with an event and a recipient column:
    - The key is event, message ID, recipient and time truncated to the second.
    - A record of an export without a message_id column takes the message ID of the records in other exports with
      the same event, recipient and second whose other filled fields agree with it, when they name exactly one
      message; otherwise it keeps none and is not matched with them (cross_file counts it).
    - A record timed to the whole second that has no copy in its second in another export, while another export
      holds the same message, event and recipient in the second before at half a second or later (a time rounded
      instead of truncated), takes that earlier second.
    - Within the key, the other fields any of the exports has are compared. Per key held by several exports, a field
      whose filled values are all the same is compared as that value in every copy (empty values and missing
      columns included) and the analysed record takes that value; a field holding two or more different filled
      values is compared as written, so the copies that differ are kept apart (and counted as conflicts).
    - The n-th copy of a key in one export matches the n-th copy in another, so records repeated inside one export
      are all kept.
    The copy kept for citation is the one with the finest timestamp, then the most filled fields, then the export
    with the lowest SHA-256, then the lowest record number, so the analysed records do not depend on the order the
    exports were intaken in. Exports without an event or recipient column are matched only on identical records
    (row_sha256), with the copy kept chosen the same way."""
    cls = _match_classes(case)
    for name in ("sg_ev", "vk_keep", "vk_dup"):   # a table here or a view (one export) from an earlier run
        for kind in ("VIEW", "TABLE"):
            try:
                con.execute(f"DROP {kind} IF EXISTS temp.{name}")
            except Exception:   # noqa: BLE001 - DuckDB refuses to drop an object of the other kind
                pass
    con.execute("CREATE OR REPLACE TEMP TABLE vk_evinfo (evidence_id INTEGER, sha_rank INTEGER, colmask BIGINT, "
                "has_mid BOOLEAN, canonical BOOLEAN)")
    canon_ok = dedup["basis"] == "canonical"
    if cls:
        con.executemany("INSERT INTO vk_evinfo VALUES (?, ?, ?, ?, ?)", [
            [c["evidence_id"], c["sha_rank"], sum(1 << DEDUP_FIELDS.index(f) for f in c["cols"]), c["has_mid"],
             canon_ok and c["canonical"]] for c in cls])
    if len(cls) <= 1:
        con.execute("CREATE OR REPLACE TEMP TABLE vk_dup (evidence_id INTEGER, ordinal BIGINT, "
                    "dup_of_evidence_id INTEGER)")
        con.execute("""CREATE OR REPLACE TEMP VIEW vk_keep AS
                       SELECT evidence_id, ordinal, [evidence_id] AS evs,
                              """ + PREC_RANK.format(c="ts_precision") + """ AS minprec FROM vk_event""")
        con.execute("CREATE OR REPLACE TEMP VIEW sg_ev AS SELECT * EXCLUDE (raw) FROM vk_event")
        return
    keep_parts, dup_parts = [], []
    prec = PREC_RANK.format(c="e.ts_precision")
    if canon_ok:
        F = [f for f in OTHER_FIELDS if any(f in c["cols"] for c in cls if c["canonical"])]
        vsel = "".join(f", coalesce(e.{f}, '') AS v_{f}" for f in F)
        filled = " + ".join(f"CAST(coalesce(e.{f}, '') <> '' AS INTEGER)" for f in CORE_FIELDS + tuple(F))
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE vk_k0 AS
            SELECT e.evidence_id, e.ordinal, coalesce(e.event, '') AS k_event, coalesce(e.email, '') AS k_email,
                   coalesce(e.message_id, '') AS m0, coalesce(date_trunc('second', e.ts_parsed), {NO_TIME}) AS t0,
                   CASE WHEN e.ts_parsed IS NULL THEN 'raw:' || coalesce(e.ts_raw, '') ELSE '' END AS k_traw,
                   {prec} AS prec,
                   coalesce(e.ts_precision IN ('subsecond', 'ms')
                            AND ((epoch_us(e.ts_parsed) % 1000000) + 1000000) % 1000000 >= 500000, false) AS frac_hi,
                   {filled} AS filled, i.sha_rank, i.colmask, i.has_mid{vsel}
            FROM vk_event e JOIN vk_evinfo i USING (evidence_id) WHERE i.canonical""")
        compat = _compat("x", "y", F)
        no_mid = any(c["canonical"] and not c["has_mid"] for c in cls)
        # A record timed to the whole second (prec 2) with a message ID and no copy in its second in another export,
        # next to a copy at half a second or later in the second before: its time was rounded.
        j1 = f"""
            g0 AS (SELECT k_event, m0, k_email, t0 FROM vk_k0 WHERE m0 <> '' AND k_traw = ''
                   GROUP BY ALL HAVING min(evidence_id) = max(evidence_id)),
            r0 AS (SELECT k_event, m0, k_email, t0 + INTERVAL 1 SECOND AS t1, min(evidence_id) AS lo_e,
                          max(evidence_id) AS hi_e
                   FROM vk_k0 WHERE m0 <> '' AND frac_hi GROUP BY ALL),
            j1 AS (SELECT y.evidence_id, y.ordinal, y.m0 AS k_mid, y.t0 - INTERVAL 1 SECOND AS k_t
                   FROM vk_k0 y SEMI JOIN g0 USING (k_event, m0, k_email, t0)
                        JOIN r0 ON r0.k_event = y.k_event AND r0.m0 = y.m0 AND r0.k_email = y.k_email
                                   AND r0.t1 = y.t0
                   WHERE y.prec = 2 AND y.m0 <> '' AND y.k_traw = ''
                         AND (r0.lo_e <> y.evidence_id OR r0.hi_e <> y.evidence_id))"""
        # A record of an export without a message_id column: the message ID (and second) of the agreeing copies in
        # exports with the column, in its own second, else across a rounded second.
        j2 = f""",
            y AS (SELECT * FROM vk_k0 WHERE NOT has_mid AND k_traw = ''),
            x AS (SELECT * FROM vk_k0 WHERE m0 <> '' AND k_traw = ''),
            p AS (SELECT y.evidence_id, y.ordinal, x.m0 AS mid, x.t0 AS tx, 0 AS sh
                  FROM y JOIN x ON x.k_event = y.k_event AND x.k_email = y.k_email AND x.t0 = y.t0 WHERE {compat}
                  UNION ALL
                  SELECT y.evidence_id, y.ordinal, x.m0, x.t0, 1
                  FROM y JOIN x ON x.k_event = y.k_event AND x.k_email = y.k_email
                                   AND x.t0 = y.t0 - INTERVAL 1 SECOND
                  WHERE y.prec = 2 AND x.frac_hi AND {compat}
                  UNION ALL
                  SELECT y.evidence_id, y.ordinal, x.m0, x.t0, 1
                  FROM y JOIN x ON x.k_event = y.k_event AND x.k_email = y.k_email
                                   AND x.t0 = y.t0 + INTERVAL 1 SECOND
                  WHERE x.prec = 2 AND y.frac_hi AND {compat}),
            q AS (SELECT * FROM p QUALIFY sh = min(sh) OVER (PARTITION BY evidence_id, ordinal)),
            j2 AS (SELECT evidence_id, ordinal, min(mid) AS k_mid, min(tx) AS k_t FROM q GROUP BY 1, 2
                   HAVING count(DISTINCT mid) = 1 AND count(DISTINCT tx) = 1)""" if no_mid else ""
        con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_res AS WITH {j1}{j2}
                        SELECT * FROM j1{' UNION ALL SELECT * FROM j2' if no_mid else ''}""")
        keys = ["k_event", "k_mid", "k_email", "k_t", "k_traw"]
        kl = ", ".join(keys)
        allk = ", ".join(keys + [f"k_{f}" for f in F])
        con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_k1 AS
                        SELECT k.* EXCLUDE (m0, t0), coalesce(r.k_mid, k.m0) AS k_mid, coalesce(r.k_t, k.t0) AS k_t
                        FROM vk_k0 k LEFT JOIN vk_res r USING (evidence_id, ordinal)""")
        con.execute("DROP TABLE IF EXISTS vk_k0")
        # The fill: per key held by several exports, a field with one filled value and an empty copy (n_f). Found on
        # hashes, then the value is read (and checked to be one) only where it is needed: aggregating every text
        # field as text takes far longer.
        need = "".join(f", min(CASE WHEN v_{f} <> '' THEN hash(v_{f}) END) = max(CASE WHEN v_{f} <> '' THEN "
                       f"hash(v_{f}) END) AND bool_or(v_{f} = '') AS n_{f}" for f in F)
        anyn = " OR ".join(f"n_{f}" for f in F) or "false"
        con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_need AS
                        SELECT * FROM (SELECT {kl}{need} FROM vk_k1 GROUP BY ALL
                                       HAVING min(evidence_id) <> max(evidence_id))
                        WHERE {anyn}""")
        vals = "".join(f", min(k.v_{f}) FILTER (WHERE g.n_{f} AND k.v_{f} <> '') AS lo_{f}, "
                       f"max(k.v_{f}) FILTER (WHERE g.n_{f} AND k.v_{f} <> '') AS hi_{f}" for f in F)
        fill = "".join(f", CASE WHEN k.v_{f} = '' AND v.lo_{f} = v.hi_{f} THEN v.lo_{f} ELSE k.v_{f} END AS k_{f}"
                       for f in F)
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE vk_k2 AS
            WITH v AS (SELECT {', '.join('k.' + c for c in keys)}{vals} FROM vk_k1 k JOIN vk_need g USING ({kl})
                       GROUP BY ALL)
            SELECT k.evidence_id, k.ordinal, k.prec, k.filled, k.sha_rank, k.colmask,
                   {', '.join('k.' + c for c in keys)}{fill}
            FROM vk_k1 k LEFT JOIN v USING ({kl})""")
        con.execute("DROP TABLE IF EXISTS vk_k1")
        con.execute("DROP TABLE IF EXISTS vk_need")
        # One number per distinct key (the merged field values), so that the windows below sort on integers.
        con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_kid AS
                        SELECT row_number() OVER () AS kid, * FROM (SELECT DISTINCT {allk} FROM vk_k2)""")
        # The copies of a record: the n-th record of a key in each export (occ). Per set: the exports holding a copy,
        # the columns they have, the finest timestamp precision, and the copy kept (finest timestamp, most filled
        # fields, lowest file SHA-256, lowest record number). Aggregated with GROUP BY: a framed window doing the same
        # takes minutes on millions of records.
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE vk_m AS
            SELECT k.evidence_id, k.ordinal, k.prec, k.filled, k.sha_rank, k.colmask, i.kid,
                   row_number() OVER (PARTITION BY k.evidence_id, i.kid ORDER BY k.ordinal) AS occ
            FROM vk_k2 k JOIN vk_kid i USING ({allk})""")
        con.execute("DROP TABLE IF EXISTS vk_k2")
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE vk_set AS
            SELECT kid, occ, list_sort(list_distinct(list(evidence_id))) AS evs, bit_or(colmask) AS cm,
                   min(prec) AS minprec, arg_min(evidence_id, {SET_RANK}) AS kept_e,
                   arg_min(ordinal, {SET_RANK}) AS kept_o
            FROM vk_m GROUP BY kid, occ""")
        dup_parts.append("SELECT m.evidence_id, m.ordinal, s.kept_e AS dup_of_evidence_id FROM vk_m m "
                         "JOIN vk_set s USING (kid, occ) WHERE m.evidence_id <> s.kept_e OR m.ordinal <> s.kept_o")
        keep_parts.append("SELECT kept_e AS evidence_id, kept_o AS ordinal, evs, minprec FROM vk_set")

        def merged(f: str, k: str) -> str:
            return f"CASE WHEN m.{k} <> '' THEN m.{k} WHEN (m.cm >> {DEDUP_FIELDS.index(f)}) & 1 = 1 THEN '' END"
        from valkyrie_ir.sendgrid.ingest import URL_DOMAIN_SQL
        rep = [f"{merged('message_id', 'k_mid')} AS message_id",
               "CASE WHEN m.k_mid <> '' THEN split_part(m.k_mid, '.', 1) END AS msg_root"]
        rep += [f"{merged(f, 'k_' + f)} AS {f}" for f in F]
        if "url" in F:
            rep.append(f"CASE WHEN coalesce(e.url, '') = m.k_url THEN e.url_domain "
                       f"ELSE {URL_DOMAIN_SQL.format(u=merged('url', 'k_url'))} END AS url_domain")
        canon_ev = f"SELECT e.* EXCLUDE (raw) REPLACE ({', '.join(rep)}) " \
                   f"FROM (SELECT x.kept_e AS evidence_id, x.kept_o AS ordinal, x.cm, i.* EXCLUDE (kid) " \
                   f"FROM vk_set x JOIN vk_kid i USING (kid)) m JOIN vk_event e USING (evidence_id, ordinal)"
    else:
        canon_ev = None
    # Identical records only, for the exports not matched on canonical fields.
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_mv AS
        SELECT e.evidence_id, e.ordinal, e.row_sha256, i.sha_rank,
               row_number() OVER (PARTITION BY e.evidence_id, e.row_sha256 ORDER BY e.ordinal) AS occ
        FROM vk_event e JOIN vk_evinfo i USING (evidence_id) WHERE NOT i.canonical""")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_setv AS
        SELECT row_sha256, occ, list_sort(list_distinct(list(evidence_id))) AS evs,
               arg_min(evidence_id, (sha_rank, evidence_id, ordinal)) AS kept_e,
               arg_min(ordinal, (sha_rank, evidence_id, ordinal)) AS kept_o
        FROM vk_mv GROUP BY row_sha256, occ""")
    dup_parts.append("SELECT m.evidence_id, m.ordinal, s.kept_e AS dup_of_evidence_id FROM vk_mv m "
                     "JOIN vk_setv s USING (row_sha256, occ) WHERE m.evidence_id <> s.kept_e OR m.ordinal <> s.kept_o")
    keep_parts.append("SELECT s.kept_e AS evidence_id, s.kept_o AS ordinal, s.evs, "
                      + PREC_RANK.format(c="e.ts_precision") + " AS minprec FROM vk_setv s JOIN vk_event e "
                      "ON e.evidence_id = s.kept_e AND e.ordinal = s.kept_o")
    con.execute("CREATE OR REPLACE TEMP TABLE vk_dup AS " + " UNION ALL ".join(dup_parts))
    con.execute("CREATE OR REPLACE TEMP TABLE vk_keep AS " + " UNION ALL ".join(keep_parts))
    verb_ev = ("SELECT e.* EXCLUDE (raw) FROM vk_setv v JOIN vk_event e ON e.evidence_id = v.kept_e "
               "AND e.ordinal = v.kept_o")
    con.execute("CREATE OR REPLACE TEMP TABLE sg_ev AS " + (f"{canon_ev} UNION ALL BY NAME {verb_ev}"
                                                            if canon_ev else verb_ev))
    for t in ("vk_m", "vk_mv", "vk_kid", "vk_set", "vk_setv"):
        con.execute(f"DROP TABLE IF EXISTS {t}")


def _json_table(con, name: str, cols: dict[str, list], types: dict[str, str] | None = None) -> None:
    """A temp table from Python lists (VARCHAR unless ``types`` names another type), bound as one JSON parameter
    per column."""
    types = types or {}
    sel = ", ".join(f"unnest(from_json(?, '[\"{types.get(c, 'VARCHAR')}\"]')) AS {c}" for c in cols)
    con.execute(f"CREATE OR REPLACE TEMP TABLE {name} AS SELECT {sel}",
                [json.dumps(list(v), ensure_ascii=True) for v in cols.values()])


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
    """Macros that replace a recipient domain or organisation name in a subject template (see rep_macro). A
    placeholder that a replacement cut into ('<<rcpt-org>>' when the organisation label is 'email') is restored."""
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_fixph(s) AS
                   regexp_replace(s, '<[^<>\\s]*(<rcpt-[a-z]+>)[^<>\\s]*>', '\\1', 'g')""")
    # 1-based position in a text of what follows its first k pieces and k occurrences of a literal of length n.
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_pos(p, k, n) AS
                   CAST(1 + coalesce(list_sum(list_transform(p[1:k], lambda vk_q: length(vk_q))), 0) + k * n
                        AS BIGINT)""")
    # lit: replaced case-insensitively wherever the characters around it are not ASCII letters or digits.
    con.execute(rep_macro("vk_mask_tok", "lower({t})", "[a-z0-9]",
                          f"'(?i){MASK_BEFORE}' || regexp_escape(lit) || '{MASK_AFTER}'"))


# The recipient name set of each connection analyze.prepare() ran on (see recipient_names).
_NAMES: dict[int, privacy.Names] = {}


def recipient_names(con) -> privacy.Names:
    """The recipient name set prepare() built for ``con`` (for the privacy gate)."""
    names = _NAMES.get(id(con))
    if names is None:
        raise RuntimeError("analyze.prepare() has not run on this connection")
    return names


def _recipients(con, source: str = "sg_ev") -> privacy.Names:
    """vk_rcpt_norm: every recipient value with its normalised address (addr: NFKC, case folded, see
    privacy.address), the key it is compared on (akey: addr with its domain in IDNA ASCII form, so 'xn--' and
    Unicode spellings match; bkey: akey without a '+tag'), its mailbox name (lp), domain (rdom, ASCII form),
    organisation domain (org), whether that is a consumer or ISP mailbox domain, and its number in the recipient name
    set (rid). vk_recipients: the distinct keys. Returns the recipient name set."""
    from valkyrie_ir import knowledge
    emails = [r[0] for r in con.execute(f"SELECT DISTINCT email FROM {source} WHERE email <> '' ORDER BY 1").fetchall()]
    rows, rid_of, recips, orgs = [], {}, [], {}
    for e in emails:
        akey = privacy.address(e)
        addr = privacy.address(e, ascii_domain=False)
        lp, at, rdom = akey.rpartition("@") if "@" in akey else ("", "", "")
        if rdom not in orgs:
            org = knowledge.registrable_domain(rdom)[0] if rdom else ""
            orgs[rdom] = (org, rdom in knowledge.CONSUMER_DOMAINS or org in knowledge.CONSUMER_DOMAINS)
        org, consumer = orgs[rdom]
        rid = None
        if at:
            rid = rid_of.get(akey)
            if rid is None:
                rid = rid_of[akey] = len(recips)
                recips.append((akey, rdom, org, consumer))
        rows.append((e, addr, akey, privacy.bkey(akey), lp, rdom, org, consumer, rid))
    cols = ("email", "addr", "akey", "bkey", "lp", "rdom", "org", "consumer", "rid")
    _json_table(con, "vk_rcpt_norm", {c: [r[i] for r in rows] for i, c in enumerate(cols)},
                {"consumer": "BOOLEAN", "rid": "BIGINT"})
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_recipients AS
                   SELECT DISTINCT akey AS addr, bkey FROM vk_rcpt_norm WHERE contains(akey, '@')""")
    names = privacy.Names(recips)
    names.bkeys = {privacy.bkey(a) for a, _, _, _ in recips}
    return names


def names_from_store(con) -> privacy.Names:
    """The recipient name set from every record in the store (all evidence, before duplicates are removed), with the
    registrable sender domains that hold no recipient name and the MX hosts, which the gate does not read as names.
    For checking question rows before they are sent to a model, and answers, without running the analysis."""
    from valkyrie_ir import knowledge
    names = _recipients(con, "sg_event")
    froms = [r[0] for r in con.execute("SELECT DISTINCT from_addr FROM sg_event WHERE from_addr <> ''").fetchall()]
    doms = {a.rpartition("@")[2].rstrip(".") for a in (privacy.address(f, ascii_domain=False) for f in froms)
            if "@" in a}
    orgs = {knowledge.registrable_domain(d)[0] for d in doms if d}
    names.add_exempt(o for o in orgs if names.mask_host(o)[0] == o)
    names.add_shown_hosts(x for d in doms | orgs if d for x in names.mask_host(d))
    names.add_exempt(r[0] for r in con.execute(
        "SELECT DISTINCT lower(rtrim(trim(mx), '.')) FROM sg_event WHERE mx <> ''").fetchall())
    return names


def _own(con, col: str, where: str = "true") -> list[tuple]:
    """(value, recipient numbers, their organisation domains other than consumer mailbox domains) for every distinct
    value of sg_ev.``col``: the recipients of the records that hold it."""
    return con.execute(f"""
        SELECT v.{col}, list(DISTINCT r.rid) FILTER (WHERE r.rid IS NOT NULL),
               list(DISTINCT r.org) FILTER (WHERE r.rid IS NOT NULL AND NOT r.consumer AND r.org <> '')
        FROM (SELECT DISTINCT {col}, email FROM sg_ev WHERE {col} IS NOT NULL AND {col} <> '' AND {where}) v
             LEFT JOIN vk_rcpt_norm r USING (email)
        GROUP BY 1""").fetchall()


def _display_name(f: str, addr: str) -> str:
    """The display name of a From value (NFC): what stands around its <...> part, or the value without its e-mail-
    like tokens; '' when it has no address."""
    m = re.match(r"(?s)^(.*?)<[^<>]*>(.*)$", f)
    if m:
        return m.group(1) + " " + m.group(2)
    return _RAW_EMAIL_TOKEN.sub("", f) if addr else ""


def _cased_local_part(fn: str, lp: str) -> str:
    """The local part ``lp`` (normalised) as written in the From value ``fn`` (NFC), so that a name in a word written
    in camel case can be found; ``lp`` when it cannot be located."""
    if not lp:
        return lp
    for cand in (fn, unicodedata.normalize("NFKC", fn)):
        if len(cand.casefold()) == len(cand):
            i = cand.casefold().rfind(lp + "@")
            if i >= 0:
                return cand[i:i + len(lp)]
    return lp


def _senders(con, names: privacy.Names) -> None:
    """vk_from_map: one row per distinct From value. addr: the address normalised as recipient addresses are (its
    domain as written); akey, bkey: as for recipients; fdom: its domain (ASCII form); is_recipient: the address is
    also a recipient address anywhere in the case (shown as '<recipient address>@domain', or withheld where it is
    the record's own recipient). Otherwise the local part is shown masked like a text (privacy.Names.local_part: the
    From domain counts as a domain the local part names; '<masked>' when some evidence has no recipient column):
    lp_shown, lp_low (normalised, for the sender key). The From
    domain and its registrable domain are masked as domains (privacy.Names.mask_host), once per domain over every
    record whose From address has it: dom_shown, org_shown. sender: lp_shown@dom_shown (the masked value itself when
    it holds no address). display_name: masked like a text."""
    from valkyrie_ir import knowledge
    froms = []
    dom_own: dict[str, list] = {}
    for f, rids, orgs in _own(con, "from_addr"):
        rids, orgs = rids or [], orgs or []
        addr = privacy.address(f, ascii_domain=False)
        dom = addr.rpartition("@")[2].rstrip(".") if "@" in addr else ""
        if dom:
            d = dom_own.setdefault(dom, [set(), set()])
            d[0].update(rids)
            d[1].update(orgs)
        froms.append((f, rids, orgs, addr, dom))
    dom_shown: dict[str, str] = {}
    org_own: dict[str, list] = {}
    org_of: dict[str, str] = {}
    for d, (r, o) in dom_own.items():
        a, u = names.mask_host(d, own=sorted(r), orgs=sorted(o))
        dom_shown[d] = a if d.isascii() else u
        org = org_of[d] = knowledge.registrable_domain(d)[0]
        x = org_own.setdefault(org, [set(), set()])
        x[0] |= r
        x[1] |= o
    org_shown: dict[str, str] = {}
    for org, (r, o) in org_own.items():
        a, u = names.mask_host(org, own=sorted(r), orgs=sorted(o))
        org_shown[org] = a if org.isascii() else u
    out = []
    for f, rids, orgs, addr, dom in froms:
        fn = unicodedata.normalize("NFC", f)
        akey = privacy.address(f)
        bk = privacy.bkey(akey)
        lp, at, _ = addr.rpartition("@") if "@" in addr else ("", "", "")
        fdom = akey.rpartition("@")[2] if "@" in akey else ""
        is_rcpt = bool(at) and bk in names.bkeys
        dn_raw = _display_name(fn, addr)
        dn = names.mask(dn_raw, own=rids, orgs=orgs)[0].strip(" \"'()") if dn_raw.strip(" \"'()") else ""
        ds = dom_shown.get(dom, dom)
        os_ = org_shown.get(org_of.get(dom, ""), org_of.get(dom, "")) if dom else ""
        if at and not is_rcpt:
            lp_low = names.local_part(_cased_local_part(fn, lp), own=rids, orgs=orgs, fdom=fdom) if lp else ""
            lp_shown = lp_low
            sender = f"{lp_shown}@{ds}"
        elif at:
            lp_shown, lp_low, sender = lp, lp, addr
        else:
            lp_shown, lp_low = "", ""
            sender = names.mask(fn, own=rids, orgs=orgs)[0]
        out.append((f, addr, akey, bk, fdom, dn, sender, lp_shown, lp_low, is_rcpt, lp_shown != lp, ds, os_))
    cols = ("from_addr", "addr", "akey", "bkey", "fdom", "display_name", "sender", "lp_shown", "lp_low",
            "is_recipient", "lp_masked", "dom_shown", "org_shown")
    _json_table(con, "vk_from_map", {c: [r[i] for r in out] for i, c in enumerate(cols)},
                {"is_recipient": "BOOLEAN", "lp_masked": "BOOLEAN"})
    # The gate leaves alone only the registrable sender domains that hold no recipient name (their subdomain labels
    # are still read), and the MX hosts.
    names.add_exempt(org for org, shown in org_shown.items() if shown == org)
    names.add_shown_hosts(list(dom_shown.values()) + list(org_shown.values()))
    mx = [r[0] for r in con.execute("SELECT DISTINCT lower(rtrim(trim(mx), '.')) FROM sg_ev WHERE mx <> ''").fetchall()]
    names.add_exempt(mx)


_COARSE = re.compile(r"[^\W_]*\d[^\W_]*")


def _coarse(s: str) -> str:
    """A subject with its numbers (and words holding digits) read as one: the unit short names are masked per."""
    return " ".join(_COARSE.sub("#", privacy.normalise(s)).split())


def _texts(con, names: privacy.Names) -> None:
    """Subjects, bounce and deferral reasons and link hosts, masked once per distinct value over every record that
    holds it (privacy.Names.mask), so that each value has one masked form in every output. For subjects, the
    organisation domains that decide where 1- and 2-character mailbox names are masked are those of every subject
    that is the same with its numbers read as one (_coarse).

    vk_subject(subject, redacted, redacted_lower, all_own): the subject as shown and normalised (lower case, NFKC),
    and whether every recipient it was sent to has their own name in it (a personalised subject rather than a word
    that equals one recipient's mailbox name). vk_subject_own(subject, rid, own_m, own_n): the recipients whose own
    mailbox name (own_m) or other name (own_n) the subject holds. vk_reason(reason, redacted). vk_click(url_domain,
    masked, masked_unicode): a link host with the clicking recipients' names and domains masked (<rcpt-mailbox>,
    <rcpt-domain>; privacy.Names.mask_host); masked is NULL when the host is unchanged, masked_unicode is the masked
    Unicode form when it differs from masked."""
    subj, own = [], []
    rows = _own(con, "subject")
    keys = [_coarse(s) for s, _, _ in rows]
    union: dict[str, set] = {}
    for (s, rids, orgs), k in zip(rows, keys):
        if orgs:
            union.setdefault(k, set()).update(orgs)
    union_f = {k: frozenset(v) for k, v in union.items()}
    short_k = {k: names.short_forms(v) for k, v in union_f.items()}
    empty = frozenset()
    for (s, rids, orgs), k in zip(rows, keys):
        rids = rids or []
        hits: dict = {}
        shown, low = names.mask(s, own=rids, orgs=union_f.get(k, empty), hits=hits, short=short_k.get(k, empty))
        subj.append((s, shown, low, bool(rids) and len(hits) == len(rids)))
        own += [(s, rid, "m" in k2, any(x != "m" for x in k2)) for rid, k2 in hits.items()]
    _json_table(con, "vk_subject", {"subject": [r[0] for r in subj], "redacted": [r[1] for r in subj],
                                    "redacted_lower": [r[2] for r in subj], "all_own": [r[3] for r in subj]},
                {"all_own": "BOOLEAN"})
    _json_table(con, "vk_subject_own", {"subject": [r[0] for r in own], "rid": [r[1] for r in own],
                                        "own_m": [r[2] for r in own], "own_n": [r[3] for r in own]},
                {"rid": "BIGINT", "own_m": "BOOLEAN", "own_n": "BOOLEAN"})
    reasons = [(r, names.mask(r, own=rids or (), orgs=orgs or ())[0]) for r, rids, orgs in _own(con, "reason")]
    _json_table(con, "vk_reason", {"reason": [r[0] for r in reasons], "redacted": [r[1] for r in reasons]})
    hosts = []
    for h, rids, orgs in _own(con, "url_domain"):
        a, u = names.mask_host(h, own=rids or (), orgs=orgs or (), own_domains=True)
        a, u = privacy.redact(a), privacy.redact(u)
        hosts.append((h, a if a != h else None, u if a != h and u != a else None))
    names.add_shown_hosts(x for h, a, u in hosts for x in (a or h, u))
    _json_table(con, "vk_click", {"url_domain": [h[0] for h in hosts], "masked": [h[1] for h in hosts],
                                  "masked_unicode": [h[2] for h in hosts]})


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
    # Duplicates across evidence files (overlapping slices) are removed from analysis, not from the store (see
    # _dedup). Records repeated inside one file are all kept.
    dedup = dedup_basis(case)
    _dedup(case, con, dedup)
    total, dups, kept = con.execute("""SELECT (SELECT count(*) FROM vk_event), (SELECT count(*) FROM vk_dup),
                                              (SELECT count(*) FROM sg_ev)""").fetchone()
    if kept != total - dups:
        raise CaseError(f"internal check failed: {total:,} records minus {dups:,} duplicates is not {kept:,}")
    con.execute(f"""CREATE OR REPLACE TEMP MACRO vk_redact(s) AS
                    regexp_replace(regexp_replace(s, '{EMAIL_TOKEN}', '<email>', 'g'), '{OBFUSCATED_EMAIL}', '<email>',
                                   'g')""")
    _mask_macros(con)
    # Words too common to treat as an organisation name when they appear in a subject (see targeting.build).
    from valkyrie_ir import knowledge
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_common AS
                   SELECT DISTINCT unnest(from_json(?, '["VARCHAR"]')) AS w""",
                [json.dumps(sorted(knowledge.common_words()), ensure_ascii=True)])
    # Recipients and their name set; From values, subjects, reasons and link hosts masked by lookup in it.
    names = _recipients(con)
    names.unchecked = tuple(privacy.missing_recipient_column(case))
    _NAMES[id(con)] = names
    _senders(con, names)
    _texts(con, names)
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


def unmatched_copies(con, case: Case, dedup: dict) -> list[dict]:
    """Records that may be copies of records in another export but were not matched, so both are counted. Each item:
    kind, evidence_ids (the exports involved), from_utc, to_utc, records (the analysed records concerned), pairs,
    upper_bound (how many records too many the counts can hold) and, for 'near miss', the reasons.

    - 'near miss': two analysed records of exports matched on canonical fields, no export holding both, with the
      same event and recipient and no two different filled values in another field, where one has no message ID
      (an export without the column whose agreeing copies name more than one message) and both fall in one second,
      or where they have the same message ID and their times differ by no more than the unit of the coarser
      timestamp precision (one second for whole seconds). Two records in one second with the same message ID that
      were not matched hold different values: they are counted in same_event_in_several_files_after_dedup instead.
    - 'not comparable': records of an export without an event or a recipient column (or, when fewer than two
      exports have both, of any export) in the time another export also holds records, when neither holds the
      other's: they are matched only when identical in every field. The upper bound is the smaller of the two
      exports' counts there."""
    cls = {c["evidence_id"]: c for c in _match_classes(case)}
    out = []
    if dedup["basis"] == "canonical":
        F = [f for f in OTHER_FIELDS if any(f in c["cols"] for c in cls.values() if c["canonical"])]
        vsel = "".join(f", coalesce(e.{f}, '') AS v_{f}" for f in F)
        unit = PREC_UNIT_US.format(r="greatest(a.minprec, b.minprec)")
        gap = "abs(epoch_us(a.t) - epoch_us(b.t))"
        rows = con.execute(f"""
            WITH s AS (SELECT e.evidence_id, e.ordinal, coalesce(e.event, '') AS ev, coalesce(e.email, '') AS em,
                              coalesce(e.message_id, '') AS mid, e.ts_parsed AS t,
                              date_trunc('second', e.ts_parsed) AS sec, k.evs, k.minprec{vsel}
                       FROM sg_ev e JOIN vk_keep k USING (evidence_id, ordinal) JOIN vk_evinfo i USING (evidence_id)
                       WHERE i.canonical AND e.ts_parsed IS NOT NULL),
                 c AS (SELECT * FROM s WHERE minprec >= 2 OR mid = ''),
                 p AS (SELECT a.evidence_id AS ae, a.ordinal AS ao, b.evidence_id AS be, b.ordinal AS bo,
                              CASE WHEN a.evs <= b.evs THEN a.evs ELSE b.evs END AS s1,
                              CASE WHEN a.evs <= b.evs THEN b.evs ELSE a.evs END AS s2,
                              least(a.t, b.t) AS lo, greatest(a.t, b.t) AS hi, a.mid = b.mid AS same_mid
                       FROM c a JOIN s b ON a.ev = b.ev AND a.em = b.em
                       WHERE NOT list_has_any(a.evs, b.evs) AND {_compat('a', 'b', F)}
                         AND CASE WHEN a.mid = b.mid THEN a.sec <> b.sec AND {gap} <= {unit}
                                  WHEN a.mid = '' OR b.mid = '' THEN a.sec = b.sec
                                       OR (greatest(a.minprec, b.minprec) >= 2 AND {gap} <= {unit})
                                  ELSE false END
                         AND (NOT (b.minprec >= 2 OR b.mid = '')
                              OR a.evidence_id < b.evidence_id
                              OR (a.evidence_id = b.evidence_id AND a.ordinal < b.ordinal))),
                 r AS (SELECT s1, s2, ae AS e, ao AS o FROM p UNION SELECT s1, s2, be, bo FROM p),
                 g AS (SELECT s1, s2, count(*) AS pairs, min(lo) AS lo, max(hi) AS hi,
                              bool_or(NOT same_mid) AS by_mid, bool_or(same_mid) AS by_time
                       FROM p GROUP BY 1, 2)
            SELECT g.s1, g.s2, g.pairs, g.lo, g.hi, g.by_mid, g.by_time, n.records
            FROM g JOIN (SELECT s1, s2, count(*) AS records FROM r GROUP BY 1, 2) n USING (s1, s2)
            ORDER BY g.s1, g.s2""").fetchall()
        for s1, s2, pairs, lo, hi, by_mid, by_time, records in rows:
            why = []
            if by_mid:
                why.append("one copy has no message ID (its export has no message_id column) and the agreeing "
                           "copies in that second name more than one message")
            if by_time:
                why.append("the copies' times differ by up to the unit of the coarser timestamp (one second for "
                           "whole seconds) and they could not be paired one to one")
            out.append({"kind": "near miss", "evidence_ids": sorted(set(s1) | set(s2)), "sides": [s1, s2],
                        "from_utc": _iso(lo), "to_utc": _iso(hi), "records": records, "pairs": pairs,
                        "upper_bound": min(pairs, records // 2), "reasons": why})
    # Exports that are matched only on identical records, in the time other exports hold records too.
    loose = [i for i, c in cls.items() if not (dedup["basis"] == "canonical" and c["canonical"])]
    spans = {r[0]: (r[1], r[2]) for r in con.execute(
        "SELECT evidence_id, min(ts_utc), max(ts_utc) FROM vk_event WHERE ts_utc IS NOT NULL GROUP BY 1").fetchall()}
    pairs = []
    for a in sorted(cls):
        for b in sorted(cls):
            if a < b and (a in loose or b in loose) and a in spans and b in spans:
                lo, hi = max(spans[a][0], spans[b][0]), min(spans[a][1], spans[b][1])
                if lo <= hi:
                    pairs.append((a, b, lo, hi))
    if pairs:
        _json_table(con, "vk_loose", {"a": [p[0] for p in pairs], "b": [p[1] for p in pairs],
                                      "lo": [_iso(p[2]) for p in pairs], "hi": [_iso(p[3]) for p in pairs]},
                    {"a": "INTEGER", "b": "INTEGER", "lo": "TIMESTAMP", "hi": "TIMESTAMP"})
        for a, b, lo, hi, na, nb in con.execute("""
                SELECT p.a, p.b, p.lo, p.hi,
                       count(*) FILTER (WHERE list_contains(k.evs, p.a) AND NOT list_contains(k.evs, p.b)),
                       count(*) FILTER (WHERE list_contains(k.evs, p.b) AND NOT list_contains(k.evs, p.a))
                FROM vk_loose p JOIN sg_ev e ON e.ts_utc >= p.lo AND e.ts_utc <= p.hi
                     JOIN vk_keep k USING (evidence_id, ordinal)
                GROUP BY 1, 2, 3, 4 ORDER BY 1, 2""").fetchall():
            if min(na, nb):
                out.append({"kind": "not comparable", "evidence_ids": [a, b], "sides": [[a], [b]],
                            "from_utc": _iso(lo), "to_utc": _iso(hi), "records": na + nb, "pairs": None,
                            "records_by_export": {str(a): na, str(b): nb}, "upper_bound": min(na, nb),
                            "loose": [x for x in (a, b) if x in loose]})
    return out


def _unmatched_findings(coverage: list[dict], unmatched: list[dict], case: Case) -> None:
    """Add a finding on each unmatched_copies item to the coverage of the export(s) that cause it: an export
    without a message_id column or timed to the whole second (or coarser) for a near miss, an export without an
    event or recipient column for records that are not comparable."""
    by_id = {c["evidence_id"]: c for c in coverage}
    cls = {c["evidence_id"]: c for c in _match_classes(case)}
    entries = {e["evidence_id"]: e for e in _activity_entries(case)}
    coarse = {i for i, c in by_id.items() if set(c.get("ts_precisions") or []) & {"s", "minute", "hour", "day"}}
    for u in unmatched:
        ids = u["evidence_ids"]
        if u["kind"] == "near miss":
            cause = [i for i in ids if (not cls[i]["has_mid"] and any("message ID" in w for w in u["reasons"]))
                     or (i in coarse and any("times" in w for w in u["reasons"]))] or ids
            for i in cause:
                others = ", ".join(str(x) for x in ids if x != i)
                by_id[i]["findings"].append(
                    f"{u['records']:,} record(s) of this export and evidence {others} between {u['from_utc']} and "
                    f"{u['to_utc']} look like copies of the same events (same event and recipient, no two different "
                    f"values in another field) but could not be matched safely: {'; '.join(u['reasons'])}. Each "
                    f"copy is counted, so record and event counts in §4 to §8 can be too high by up to "
                    f"{u['upper_bound']:,} there.")
        else:
            for i in u["loose"]:
                other = [x for x in ids if x != i][0]
                miss = [f for f in ("event", "email") if f not in (entries[i].get("column_map") or {})]
                what = (f"this export has no {' or '.join(miss)} column" if miss else
                        "fewer than two exports have both an event and a recipient column")
                by_id[i]["findings"].append(
                    f"Between {u['from_utc']} and {u['to_utc']} this export and evidence {other} both hold records, "
                    f"but {what}, so their records are matched only when identical in every field. "
                    f"{u['records_by_export'][str(i)]:,} record(s) of this export and "
                    f"{u['records_by_export'][str(other)]:,} of evidence {other} there are not matched; if they are "
                    f"copies, record and event counts in §4 to §8 are too high by up to {u['upper_bound']:,}.")


def cross_file(con, case: Case, coverage: list[dict], dedup: dict) -> dict:
    dup = _rows(con, """SELECT evidence_id, dup_of_evidence_id AS duplicate_of_evidence_id, count(*) AS records
                        FROM vk_dup GROUP BY 1, 2 ORDER BY 1, 2""")
    within = con.execute("""SELECT coalesce(sum(n - 1), 0) FROM (SELECT count(*) AS n FROM vk_event
                            GROUP BY evidence_id, row_sha256 HAVING count(*) > 1)""").fetchone()[0]
    # Analysed records of one message, event, second and recipient whose copies come from different exports (no
    # export holds both): copies kept apart because they hold different values.
    semantic = 0 if len(_activity_entries(case)) < 2 else con.execute("""
        WITH s AS (SELECT e.evidence_id, e.ordinal, e.message_id, e.event, date_trunc('second', e.ts_utc) AS sec,
                          e.email, k.evs
                   FROM sg_ev e JOIN vk_keep k USING (evidence_id, ordinal)
                   WHERE e.message_id <> '' AND e.ts_utc IS NOT NULL),
             d AS (SELECT message_id, event, sec, email FROM s GROUP BY ALL HAVING count(*) > 1),
             s2 AS (SELECT * FROM s SEMI JOIN d USING (message_id, event, sec, email))
        SELECT count(DISTINCT (a.evidence_id, a.ordinal))
        FROM s2 a JOIN s2 b USING (message_id, event, sec, email)
        WHERE NOT list_has_any(a.evs, b.evs)""").fetchone()[0]
    unmatched = unmatched_copies(con, case, dedup) if len(_activity_entries(case)) >= 2 else []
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
            "same_event_in_several_files_after_dedup": int(semantic), "unmatched_copies": unmatched,
            "possible_double_count": sum(u["upper_bound"] for u in unmatched), "time_overlaps": overlaps,
            "combined_span": {"from_utc": _iso(lo), "to_utc": _iso(hi + timedelta(seconds=1)) if hi else None,
                              "bounded_by": bounded_by, "basis": basis},
            "combined_check": check, "not_evaluable_exports": not_eval,
            "combined_empty_minute_ranges": combined, "unrequested_ranges": unrequested}


def covered_intervals(case: Case, coverage: list[dict]) -> list[dict]:
    """The time each activity export covers, as [from, to) intervals: what its records can show (counts there are
    measured; a zero means no record), as opposed to time no export holds.

    - An export below the cap with a recorded window covers the window.
    - An export at or near the cap whose missing part is the end covers the window up to its last record, that
      instant excluded (the cap can cut records off there), and at most up to one second after its last send; one
      whose missing part is the start covers it from just after its first record (the unit of its coarsest
      timestamp precision later), and at least from one second before its first send.
    - Any other export at or near the cap, and an export without a recorded window, covers the span of its sends
      (of all its records when it holds no send).
    An export with no usable timestamp covers nothing. ``complete`` is false where records are known to be missing
    inside the interval (an export at the cap whose missing part is not one end, or lines accepted with
    --accept-unaccounted-lines): counts there are lower bounds. Records an export holds outside the part it covers
    (events that trail its window, such as opens and clicks of its last sends, the records at a capped export's
    last instant, or a stray record) never make that time covered: the series mark it 'not covered, has records'
    and the Stats comparison counts the day's figure as a lower bound."""
    entries = {e["evidence_id"]: e for e in _activity_entries(case)}
    one = timedelta(seconds=1)
    unit_of = {"subsecond": timedelta(microseconds=1), "ms": timedelta(milliseconds=1), "s": one,
               "minute": timedelta(minutes=1), "hour": timedelta(hours=1), "day": timedelta(days=1)}
    out = []
    for c in coverage:
        e = entries[c["evidence_id"]]
        fa, la = _parse_iso(c["all_events_first_utc"]), _parse_iso(c["all_events_last_utc"])
        if not fa:
            continue
        fb, lbs = _parse_iso(c["first_utc"]) or fa, _parse_iso(c["last_utc"]) or la
        rs, re_ = _parse_iso(e.get("requested_start")), _parse_iso(e.get("requested_end"))
        miss = (c.get("edges") or {}).get("missing")
        why = ("lines accepted at intake as not accounted for (--accept-unaccounted-lines)"
               if c.get("lines_unaccounted") else None)
        if rs and re_ and not c["cap"]:
            lo, hi, by = rs, re_, "requested window"
        elif rs and re_ and miss == "end":
            last = _parse_iso_us(c["all_events_last_utc"])
            hi = max(rs, min(last, (_parse_iso_us(c["last_utc"]) or last) + one))
            lo, by = rs, "requested window up to the last record (that instant excluded)"
        elif rs and re_ and miss == "start":
            first = _parse_iso_us(c["all_events_first_utc"])
            unit = max((unit_of.get(p, one) for p in c.get("ts_precisions") or []), default=one)
            lo = min(re_, max(first + unit, (_parse_iso_us(c["first_utc"]) or first) - one))
            hi, by = re_, "requested window from just after the first record"
        else:
            lo, hi, by = fb, lbs + one, f"first and last {c['span_basis']}"
            if c["cap"]:
                why = why or "at or near the export cap, with records missing inside the time it covers"
        out.append({"evidence_id": c["evidence_id"], "from_utc": _iso(lo), "to_utc": _iso(hi),
                    "complete": why is None, "bounded_by": by, "_lo": lo, "_hi": hi, "_why": why})
    return out


def _union(iv: list[tuple[datetime, datetime]]) -> list[tuple[datetime, datetime]]:
    out: list[list] = []
    for lo, hi in sorted(iv):
        if out and lo <= out[-1][1]:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return [(a, b) for a, b in out]


def load_cover(con, intervals: list[dict]) -> None:
    """vk_cover(lo, hi, complete): the union of the complete intervals (complete = true) and the union of all of
    them (complete = false), each as non-overlapping [lo, hi) rows."""
    rows = [(a, b, True) for a, b in _union([(i["_lo"], i["_hi"]) for i in intervals if i["complete"]])]
    rows += [(a, b, False) for a, b in _union([(i["_lo"], i["_hi"]) for i in intervals])]
    con.execute("CREATE OR REPLACE TEMP TABLE vk_cover (lo TIMESTAMP, hi TIMESTAMP, complete BOOLEAN)")
    if rows:
        con.executemany("INSERT INTO vk_cover VALUES (?, ?, ?)", rows)


def covered_seconds(intervals: list[dict], lo: datetime, hi: datetime) -> float:
    """Seconds of [lo, hi) inside any covered interval."""
    return sum(max((min(b, hi) - max(a, lo)).total_seconds(), 0.0)
               for a, b in _union([(i["_lo"], i["_hi"]) for i in intervals]))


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


COVERED, PARTLY, NOT_COVERED = "covered", "partly", "not covered"
NOT_COVERED_RECORDS = "not covered, has records"


def series_sql(unit: str, span: dict, metrics, ev_ok: bool) -> str:
    """Records per unit: filled inside the span, units with records outside it. Event metrics are NULL (not zero)
    when no export has an event column, or when none of the unit's records has one; records_without_event counts the
    unit's records from exports without the column (a count next to such records is a lower bound).

    ``coverage`` (from vk_cover, see covered_intervals): 'covered' when the whole unit lies in time the exports cover
    completely, 'partly' when some of it lies in covered time, 'not covered' when none does and the unit holds no
    record, 'not covered, has records' when none does but the exports hold records in it (events that trail an
    export's window, or a stray record). A unit no export covers and without records has every count NULL (n/a): no
    export can show what happened then. In a unit no export covers that holds records, each count that is 0 is NULL
    too, for the same reason, and the others are lower bounds. Counts of a unit that is not wholly covered are lower
    bounds."""
    label, fmt = {"hour": ("hour", "%Y-%m-%dT%H:00:00Z"), "minute": ("minute_utc", "%Y-%m-%dT%H:%M:00Z")}[unit]
    secs = {"hour": 3600, "minute": 60}[unit]
    cnt = ", ".join(f"count(*) FILTER (WHERE {f}) AS {n}" for n, f in metrics)
    nc = f"(cv.coverage = '{NOT_COVERED}' AND coalesce(c.records, 0) = 0)"
    outside = f"(cv.coverage = '{NOT_COVERED}' AND c.records > 0)"
    if ev_ok:
        sel = ", ".join(f"CASE WHEN {nc} OR (c.records > 0 AND c.records_without_event = c.records) "
                        f"OR ({outside} AND coalesce(c.{n}, 0) = 0) THEN NULL "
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
             a AS (SELECT t FROM g UNION SELECT t FROM c),
             cv AS (SELECT a.t,
                           CASE WHEN coalesce(sum(epoch(least(v.hi, a.t + INTERVAL 1 {unit}))
                                                  - epoch(greatest(v.lo, a.t))) FILTER (WHERE v.complete), 0)
                                     >= {secs} THEN '{COVERED}'
                                WHEN count(v.lo) FILTER (WHERE NOT v.complete) > 0 THEN '{PARTLY}'
                                ELSE '{NOT_COVERED}' END AS coverage
                    FROM a LEFT JOIN vk_cover v ON v.lo < a.t + INTERVAL 1 {unit} AND v.hi > a.t GROUP BY a.t)
        SELECT strftime(a.t, '{fmt}') AS {label}, CASE WHEN {nc} THEN NULL ELSE coalesce(c.records, 0) END AS records,
               {sel},
               CASE WHEN {nc} THEN NULL ELSE coalesce(c.records_without_event, 0) END AS records_without_event,
               CASE WHEN {outside} THEN '{NOT_COVERED_RECORDS}' ELSE cv.coverage END AS coverage
        FROM a LEFT JOIN c USING (t) JOIN cv USING (t) ORDER BY a.t"""


def _daily(hourly: list[dict]) -> list[dict]:
    """Days from the hourly series: the hours' counts added up. An event count is NULL when no export has an event
    column or when none of the day's records has one; every count is NULL when no hour of the day is covered and none
    has records, and a count is NULL when it is NULL in every hour. A day is 'covered' when all 24 hours are, 'not
    covered' when none of its hours is covered or partly covered and none has records, 'not covered, has records'
    when none of its hours is covered or partly covered but some have records, and 'partly' otherwise."""
    out: dict[str, dict] = {}
    cov: dict[str, list[str]] = {}
    for h in hourly:
        d = out.setdefault(h["hour"][:10], {"day": h["hour"][:10]})
        cov.setdefault(d["day"], []).append(h.get("coverage") or NOT_COVERED)
        for k, v in h.items():
            if k in ("hour", "coverage"):
                continue
            if v is None:
                d.setdefault(k, None)
            else:
                d[k] = (d.get(k) or 0) + v
    for d in out.values():
        if d.get("records") and d.get("records_without_event") == d["records"]:
            d.update({k: None for k in d if k not in ("day", "records", "records_without_event")})
        c = cov[d["day"]]
        d["coverage"] = (COVERED if len(c) == 24 and all(x == COVERED for x in c)
                         else NOT_COVERED if all(x == NOT_COVERED for x in c)
                         else NOT_COVERED_RECORDS if all(x in (NOT_COVERED, NOT_COVERED_RECORDS) for x in c)
                         else PARTLY)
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
                            ORDER BY ts_utc {order}, record_id {order} LIMIT 1""")
        if r:
            r[0]["ts_utc"] = _iso(r[0]["ts_utc"])
            cite[label] = r[0]
    span = series_span(con, case)
    hourly = _rows(con, series_sql("hour", span, HOURLY_METRICS, ev_ok))
    daily = _daily(hourly)
    series = {k: v for k, v in span.items() if not k.startswith("_")}
    series.update(hours=len(hourly), days=len(daily),
                  hours_not_covered=sum(1 for h in hourly if h["coverage"] == NOT_COVERED),
                  hours_partly_covered=sum(1 for h in hourly if h["coverage"] == PARTLY),
                  hours_not_covered_with_records=sum(1 for h in hourly if h["coverage"] == NOT_COVERED_RECORDS),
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
    # API keys per originating IP: a count only where some record of the IP holds a key ID. Where the column exists
    # but is empty in every record of the IP, the count is NULL and api_key_id_values says 'empty in every record'
    # (the key is not recorded, which is not the same as no key); 'not in this export' where none of the IP's
    # records comes from an export with the column.
    keyed = "count(*) FILTER (WHERE api_key_id <> '')"
    if "api_key_id" in none:
        api_keys = "CAST(NULL AS BIGINT) AS api_keys, 'not in this export' AS api_key_id_values"
    else:
        api_keys = (f"CASE WHEN {keyed} = 0 THEN NULL "
                    f"ELSE count(DISTINCT api_key_id) FILTER (WHERE api_key_id <> '') END AS api_keys, "
                    f"CASE WHEN count(api_key_id) = 0 THEN 'not in this export' "
                    f"WHEN {keyed} = 0 THEN 'empty in every record' ELSE 'recorded' END AS api_key_id_values")
    keys_empty = "api_key_id" not in none and not con.execute(
        "SELECT count(*) FROM sg_ev WHERE api_key_id <> ''").fetchone()[0]
    inv = {
        "originating_ips": _inventory(con, f"""
            SELECT originating_ip AS ip, {m("event = 'processed'", "processed")}, count(*) AS records, {rwe},
                   {d("count(DISTINCT message_id) FILTER (WHERE message_id <> '')", "messages", "message_id")},
                   {(f"count(DISTINCT {REQUEST_KEY}) FILTER (WHERE {REQUEST_KEY} <> '')" if req_ok else
                     "CAST(NULL AS BIGINT)")} AS request_keys,
                   {api_keys},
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
        # counted in 'addresses'); the restricted export lists them. Display names are not shown for either. Other
        # From addresses are shown with recipient names in the local part and the display name masked
        # (vk_from_map, one masked form per From value).
        "senders": _inventory(con, f"""
            SELECT sender AS from_addr, count(DISTINCT addr) FILTER (WHERE addr <> '') AS addresses,
                   CASE WHEN sender = '{WITHHELD}' OR starts_with(sender, '{RCPT_MASK}') THEN NULL
                        ELSE count(DISTINCT display_name) FILTER (WHERE display_name <> '') END AS display_names,
                   CASE WHEN sender <> '{WITHHELD}' AND NOT starts_with(sender, '{RCPT_MASK}')
                             AND count(DISTINCT display_name) FILTER (WHERE display_name <> '') = 1
                        THEN max(display_name) FILTER (WHERE display_name <> '') END AS display_name,
                   {m("event = 'processed'", "processed")}, count(*) AS records, {rwe},
                   {d("count(DISTINCT subject_shown)", "subjects", "subject")},
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM (SELECT e.event, v.redacted AS subject_shown, e.ts_utc, f.addr, f.display_name,
                         CASE WHEN f.addr = '' THEN f.sender
                              WHEN r.bkey = f.bkey THEN '{WITHHELD}'
                              WHEN f.is_recipient THEN '{RCPT_MASK}@' || split_part(f.addr, '@', 2)
                              ELSE f.sender END AS sender
                  FROM sg_ev e JOIN vk_from_map f USING (from_addr) LEFT JOIN vk_rcpt_norm r USING (email)
                       LEFT JOIN vk_subject v ON v.subject = e.subject)
            GROUP BY 1 ORDER BY processed DESC NULLS LAST, records DESC, from_addr""", top,
                              na=_na(avail, processed="event", subjects="subject")),
        # Subjects as masked once per distinct subject (vk_subject): recipient mailbox names by lookup, the names of
        # each subject's own recipients, e-mail-like tokens.
        "subjects": _inventory(con, f"""
            WITH x AS (
                SELECT subject, count(*) FILTER (WHERE event = 'processed') AS processed, count(*) AS records,
                       count(*) FILTER (WHERE event IS NULL) AS records_without_event,
                       min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
                FROM sg_ev WHERE subject <> '' GROUP BY 1)
            SELECT s.redacted AS subject,
                   {("CASE WHEN sum(x.records_without_event) = sum(x.records) THEN NULL ELSE sum(x.processed) END"
                     if ev_ok else "CAST(NULL AS BIGINT)")} AS processed,
                   sum(x.records) AS records, sum(x.records_without_event) AS records_without_event,
                   min(x.first_utc) AS first_utc, max(x.last_utc) AS last_utc
            FROM x JOIN vk_subject s USING (subject)
            GROUP BY 1 ORDER BY processed DESC NULLS LAST, records DESC, subject""",
                               top, na=_na(avail, processed="event")),
        # Link hosts that spell out a clicking recipient's name or domain (or another recipient's name) are shown
        # masked (vk_click).
        "link_domains": _inventory(con, f"""
            SELECT coalesce(c.masked, m.ascii, e.url_domain) AS url_domain,
                   CASE WHEN c.masked IS NULL THEN coalesce(max(k.unicode), '')
                        ELSE coalesce(max(c.masked_unicode), '') END AS url_domain_unicode,
                   CASE WHEN c.masked IS NULL THEN coalesce(max(k.flags), '')
                        ELSE 'recipient details masked' END AS idn_flags,
                   count(DISTINCT e.url_domain) AS raw_forms,
                   count(*) AS clicks,
                   {d("count(DISTINCT e.email) FILTER (WHERE e.email <> '')", "recipients", "email")},
                   min(e.ts_utc) AS first_utc, max(e.ts_utc) AS last_utc
            FROM sg_ev e JOIN vk_click c USING (url_domain)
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
        # Reasons as masked once per distinct reason (vk_reason), as subjects are.
        "reasons": _inventory(con, f"""
            SELECT coalesce(e.event, '(no event column)') AS event, v.redacted AS reason, count(*) AS records
            FROM sg_ev e JOIN vk_reason v USING (reason) WHERE e.reason <> ''
            GROUP BY 1, 2 ORDER BY records DESC, event, reason""", top, times=()),
        "outbound_ips": _inventory(con, """
            SELECT outbound_ip AS ip, coalesce(outbound_ip_type, '') AS ip_type, count(*) AS records,
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM sg_ev WHERE outbound_ip <> '' GROUP BY 1, 2 ORDER BY records DESC, ip, ip_type""", top),
    }
    for r in inv["originating_ips"]["rows"]:
        r["ip_class"] = ip_class(r["ip"])
    if keys_empty:
        why = "api_key_id is empty in every record"
        inv["originating_ips"]["empty_columns"] = {"api_keys": why}
        inv["api_keys"]["empty"] = why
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


def reconcile_stats(con, case: Case, avail: dict, coverage: list[dict],
                    intervals: list[dict] | None = None) -> dict | None:
    """SendGrid's daily statistics next to the messages the exports hold per UTC day. A day that no export covers
    (see covered_intervals) and on which the exports hold no send is 'not covered': the exports' figure is n/a, not
    0, even when they hold other records on it (opens, clicks or deliveries that trail an export's window). The
    covered minutes come from the covered intervals only. Where a covered interval is incomplete, or the day holds
    sends outside covered time, the exports' figure is a lower bound."""
    sts = _stats_entries(case)
    if not sts:
        return None
    intervals = intervals if intervals is not None else covered_intervals(case, coverage)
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
        SELECT CAST(ts_utc AS DATE) AS day, count(*) AS records,
               count(DISTINCT message_id) FILTER (WHERE event = 'processed' AND message_id <> '') AS messages,
               count(DISTINCT date_trunc('minute', ts_utc)) FILTER (WHERE event = 'processed') AS minutes,
               count(*) FILTER (WHERE event = 'processed') AS processed_records,
               count(*) FILTER (WHERE event = 'processed' AND coalesce(message_id, '') = '') AS processed_without_id
        FROM sg_ev WHERE ts_utc IS NOT NULL GROUP BY 1""")}
    # Sends in time no export covers (vk_cover rows with complete = false are the union of every covered interval):
    # for example at the last instant of an export cut off by the cap, or outside a wrongly recorded window.
    outside = dict(con.execute("""
        SELECT CAST(e.ts_utc AS DATE), count(*) FROM sg_ev e
        LEFT JOIN (SELECT lo, hi FROM vk_cover WHERE NOT complete) v ON e.ts_utc >= v.lo AND e.ts_utc < v.hi
        WHERE e.event = 'processed' AND e.ts_utc IS NOT NULL AND v.lo IS NULL GROUP BY 1""").fetchall())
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
        d0 = datetime(day.year, day.month, day.day) if hasattr(day, "year") else _parse_iso(f"{day}T00:00:00Z")
        d1 = d0 + timedelta(days=1)
        cover_min = math.ceil(covered_seconds(intervals, d0, d1) / 60)
        row["activity_minutes_covered"] = cover_min
        sends = pd.get("processed_records", 0)
        if not cover_min and not sends:
            held = pd.get("records", 0)
            also = (f"; the exports hold {held:,} record(s) on this day, none of them a send and all outside the time "
                    f"the exports cover (for example opens, clicks or deliveries that trail an export's window), "
                    f"so they say nothing about how many messages were sent" if held else "")
            row.update(activity_processed_messages=None, activity_count_is="not covered",
                       comparison="not covered: no activity export covers this UTC day (it lies outside every "
                                  "export's requested window or span of sends, or in a part reported missing), so "
                                  "the exports cannot show its messages" + also)
            rows.append(row)
            continue
        # Exports whose covered time on this day is known to miss records (at the cap, unaccounted lines).
        gaps_in = {i["evidence_id"]: i["_why"] for i in intervals
                   if not i["complete"] and i["_lo"] < d1 and i["_hi"] > d0}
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
            limits += [f"evidence {i} ({why})" for i, why in sorted(gaps_in.items()) if i not in uncountable]
            without_id = pd.get("processed_without_id", 0)
            if without_id:
                limits.append(f"{without_id:,} 'processed' record(s) without a message_id")
            if not cover_min:
                limits.append(f"no export covers this day, yet the exports hold {sends:,} 'processed' record(s) on "
                              f"it (check the recorded requested windows)")
            elif outside.get(day):
                limits.append(f"{outside[day]:,} 'processed' record(s) on this day lie outside the time the exports "
                              f"cover (for example at the last instant of an export cut off by the cap, or outside "
                              f"a recorded requested window)")
            row["activity_count_is"] = "lower bound" if limits else "exact"
            text = (f"exports cover {cover_min:,} of 1,440 minutes of this UTC day (whole or in part) and have send "
                    f"events in {mins:,}")
            row["comparison"] = (f"lower bound, not counted: {'; '.join(limits)}. " + text[0].upper() + text[1:]
                                 if limits else text)
        elif stype == "subuser" and has_subuser:
            a = sub_rows.get((day, sname))
            row["activity_processed_messages"] = a["messages"] if a else 0
            lower = (avail["subuser"]["state"] == "some" or any(i in uncountable for i in day_ids.get(day, []))
                     or bool(gaps_in) or not cover_min or bool(outside.get(day)))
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
    from valkyrie_ir.sendgrid.ingest import ACK_KEY
    for e in case.evidence:
        if e.get("role") in ("member-not-parsed", "member-skipped", "member-duplicate"):
            ack = bool(e.get(ACK_KEY)) and e.get("role") != "member-duplicate"
            add(f"Evidence {e['evidence_id']} ({e['path']}) was not parsed: {e.get('reason')}"
                + (" (acknowledged as not needed with 'evidence annotate --acknowledge-not-parsed')." if ack else
                   "." if e.get("role") == "member-duplicate" else
                   f". If it is not needed, record that with 'valkyrie-ir evidence annotate CASE "
                   f"{e['evidence_id']} --acknowledge-not-parsed'."),
                e.get("role") != "member-duplicate" and not ack)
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
        how = (" They were matched on message ID, event, recipient and time to the second, and on the other fields "
               "where both copies fill them; each analysed record takes every field from whichever copy fills it "
               "(§3)." if cross["dedup"]["basis"] == "canonical" else "")
        add(f"{removed:,} record(s) appear in more than one export (overlapping slices) and are counted once.{how}",
            False)
    if cross["same_event_in_several_files_after_dedup"]:
        why = ("the copies hold different filled values in a field (or one copy leaves empty a field that the "
               "others fill with different values)" if cross["dedup"]["basis"] == "canonical"
               else "the exports are matched only on identical records")
        add(f"{cross['same_event_in_several_files_after_dedup']:,} record(s) describe the same message, event, time "
            f"(to the second) and recipient in several exports but were not matched as duplicates, because {why} "
            f"({cross['dedup']['note']}). Each copy is counted, so record and event counts in §4 to §8 can be too "
            f"high by up to that number; distinct messages and recipients are not affected.")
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
            if r["scope"] == "global" and r.get("activity_count_is") == "not covered":
                if r["stats_processed"]:
                    add(f"SendGrid statistics: {r['stats_processed']:,} messages processed on {r['day']}; no activity "
                        f"export covers this day, so none of them is in the evidence (§10).")
            elif r["scope"] == "global" and r.get("processed_delta") is not None and r["stats_processed"]:
                share = r["activity_processed_messages"] / r["stats_processed"] * 100
                lower = r.get("activity_count_is") == "lower bound"
                part = r.get("activity_minutes_covered", 1440) < 1440
                add(f"SendGrid statistics: {r['stats_processed']:,} messages processed on {r['day']}; the exports "
                    f"hold {'at least ' if lower else ''}{r['activity_processed_messages']:,} ({share:.1f}%)"
                    + (f", and cover only {r['activity_minutes_covered']:,} of its 1,440 minutes" if part else "")
                    + (" (§10 says why this is a lower bound)." if lower else "."),
                    lower or part or r["processed_delta"] != 0)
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


ADDRESS_WITHHELD = "<withheld: holds a recipient address>"
# ASCII text without one of these cannot hold an address in a form the gate reads; other text is always checked.
_ADDRESS_HINT = re.compile(r"[@%&(\[{=]|\bat\b", re.I)


_RENDER_SPACES = ("Cc", "Cf", "Zl", "Zp")   # what report.clean shows as a space (controls, format, separators)
# The lengths at which the Markdown report cuts evidence text (report.clean and report.code): a file's name at 60, an
# export filter at 80 (section 2) and 200 (section 3), custody at 120. A cut is followed by ' …[truncated]'.
SHOWN_CUTS = (60, 80, 120, 200)
CUT_MARK = " …[truncated]"


def _rendered(s: str) -> str:
    """``s`` as the Markdown report shows it: control, format and line or paragraph separator characters (line
    breaks included) as spaces."""
    return "".join(" " if unicodedata.category(ch) in _RENDER_SPACES else ch for ch in s)


def _shown_forms(s: str) -> set[str]:
    """``s`` as the reports can show it, other than as it is: in the Markdown report (control, format and separator
    characters as spaces; in code spans, '`' as "'" and '|' escaped; cut at each of SHOWN_CUTS, also the part after
    the last '/', which is how a file name is shown) and in the JSON report (control characters as escapes)."""
    md = _rendered(s)
    span = md.replace("`", "'").replace("|", "\\|")
    forms = {json.dumps(s, ensure_ascii=False)[1:-1]}
    for x in {md, span, md.rsplit("/", 1)[-1], span.rsplit("/", 1)[-1]}:
        forms |= {x[:n] + CUT_MARK for n in SHOWN_CUTS if len(x) > n}
        forms.add(x)
    return forms - {s}


def _redact_tree(v, gate=None, held: list | None = None, where: tuple = (), keys=None):
    """Every string in ``v`` with its e-mail-like tokens replaced with <email> (evidence file names, export filters,
    custody notes and other text given at intake or with 'evidence annotate' can hold a recipient address). With
    ``keys`` (the recipient address keys) or ``gate`` (privacy.Gate), a recipient address written another way ('name
    at domain') also becomes <email>; with ``gate``, a string that still holds a recipient address, or that holds
    one as an output shows it (_shown_forms: in the Markdown report, with its control, format and separator characters
    read as spaces, 'jo at' and a line break before the domain, a soft hyphen or a control character between the
    parts, or cut to its shown length right after the recipient's domain; in the JSON report, with its control
    characters written as escapes), becomes ADDRESS_WITHHELD; its place (the keys leading to it) is added to
    ``held``."""
    if isinstance(v, str):
        r = privacy.redact(v, keys)
        if gate is not None and r:
            hidden = False
            for shown in _shown_forms(r):
                probe = shown[:-len(CUT_MARK)] if shown.endswith(CUT_MARK) else shown   # the mark is no address
                if (not probe.isascii() or _ADDRESS_HINT.search(probe)) and (
                        privacy.redact(shown, keys) != shown or gate.clean(shown)[1]
                        or gate.address_lines(privacy.normalise(shown))):
                    hidden = True
                    break
            c, addr = (gate.clean(r) if (not r.isascii() or _ADDRESS_HINT.search(r)) else (r, False))
            if addr or hidden:
                if held is not None:
                    held.append(where)
                return ADDRESS_WITHHELD
            return c
        return r
    if isinstance(v, list):
        return [_redact_tree(x, gate, held, where + (i,), keys) for i, x in enumerate(v)]
    if isinstance(v, dict):
        return {k: _redact_tree(x, gate, held, where + (k,), keys) for k, x in v.items()}
    return v


def _held_field(where: tuple) -> str:
    """'note', 'filter' ... or 'annotation history (note)' for the place of a value _redact_tree withheld."""
    names = [w for w in where if isinstance(w, str)]
    if names and names[0] == "annotations":
        field = names[2] if len(names) > 2 else "changes"
        return f"annotation history ({field})"
    return names[0] if names else "value"


def analyze(case: Case, con, top: int = 25) -> dict:
    dedup = prepare(case, con)
    avail = field_availability(case)
    coverage = [file_coverage(con, e) for e in _activity_entries(case)]
    cross = cross_file(con, case, coverage, dedup)
    _unmatched_findings(coverage, cross["unmatched_copies"], case)
    intervals = covered_intervals(case, coverage)
    load_cover(con, intervals)
    cross["covered_intervals"] = [{k: v for k, v in i.items() if not k.startswith("_")} for i in intervals]
    summary = global_summary(con, case, top, avail)
    rec = reconcile_stats(con, case, avail, coverage, intervals)
    items = headline(case, coverage, cross, summary, rec)
    tg = None
    if _activity_entries(case):
        from valkyrie_ir.sendgrid import targeting
        targeting.build(con, avail)
        tg = targeting.analyze(con, avail, top)
        en = tg.get("enrichment") or {}
        cv = en.get("coverage") or {}
        n_s, n_d = cv.get("subjects_answers_unmatched") or 0, cv.get("domains_answers_unmatched") or 0
        if n_s or n_d:
            items.append({"text": f"{n_s:,} imported subject answer(s) and {n_d:,} domain answer(s) match no campaign or "
                                  f"organisation domain of this analysis: the evidence or the grouping changed after "
                                  f"their export. Run 'valkyrie-ir sendgrid enrich-export' again and import answers "
                                  f"for the new questions (§9).", "attention": True})
        wh = en.get("withheld") or []
        if wh:
            where = "; ".join(f"import {w['import_id']}, {w['kind']} key {w['key'][:80]!r}, {w['column']}"
                              for w in wh[:10]) + (f"; and {len(wh) - 10:,} more" if len(wh) > 10 else "")
            items.append({"text": f"{len(wh):,} imported answer value(s) hold a recipient address and are shown as "
                                  f"'<withheld: holds a recipient address>' ({where}). Import a corrected answer for "
                                  f"each key with 'valkyrie-ir sendgrid enrich-import' (the latest import wins).",
                          "attention": True})
    # Text given at intake or with 'evidence annotate' (and kept in each entry's annotation history) is shown with a
    # recipient address in any form withheld, so that a note never refuses the report; section 1 says where.
    names = recipient_names(con)
    keys = names.keys
    gate = names.gate()
    held: list[tuple] = []
    evidence = [_redact_tree(e, gate, held, (e.get("evidence_id"),), keys) for e in case.evidence]
    if held:
        places: dict = {}
        for w in held:
            places.setdefault(w[0], []).append(_held_field(w[1:]))
        items.append({"text": "Evidence details hold a recipient address and are shown as '" + ADDRESS_WITHHELD
                              + "': " + "; ".join(f"evidence {eid}: {', '.join(sorted(set(f)))}"
                                                  for eid, f in places.items())
                              + ". Correct the current value with 'valkyrie-ir evidence annotate'; earlier values stay "
                                "in the annotation history and stay withheld.", "attention": False})
    items = _redact_tree(items, gate, keys=keys)
    return {
        "case_id": privacy.redact(case.data["case_id"], keys),
        "evidence": evidence,
        "coverage": _redact_tree(coverage, gate, keys=keys),
        "cross_file": cross,
        "summary": summary,
        "reconciliation": rec,
        "targeting": tg,
        "headline": [i["text"] for i in items],
        "headline_items": items,
        "attention": any(i["attention"] for i in items) or not summary["totals"]["records"],
        "cannot_see": _redact_tree(cannot_see(case, coverage, cross, summary, avail), gate, keys=keys),
        "has_activity": bool(summary["totals"]["records"]),
        "privacy": names.summary(),
    }
