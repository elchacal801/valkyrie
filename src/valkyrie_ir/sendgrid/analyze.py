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
# The boundaries a recipient domain (or organization name) is replaced within a subject template: the characters on
# either side are not ASCII letters or digits. Groups 1 and 2 are kept (SQL literal bodies).
MASK_BEFORE = "(^|[^a-z0-9])"
MASK_AFTER = "($|[^a-z0-9])"
MBOX = privacy.MBOX
# An e-mail-like token in raw text (before normalization), for display names. It starts where a token starts, so
# that a long token without '@' is read once.
_RAW_EMAIL_TOKEN = re.compile(r"(?<![^\s<>()\[\]\"',;:])[^\s<>()\[\]\"',;:]*(?:[@＠﹫]|%40)[^\s<>()\[\]\"',;:]+")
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
    """The class of a plain IPv4 or IPv6 address. Anything else is 'not an IP address': a value with characters
    other than hex digits, ':' and '.', so also one in brackets, with a zone or scope suffix ('fe80::1%eth0'), a
    port, a prefix length or white space."""
    if not value or not re.fullmatch(r"[0-9A-Fa-f:.]+", value):
        return "not an IP address"
    try:
        ip = ipaddress.ip_address(value)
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


# Event names SendGrid writes (lower-cased at intake). Any other value of an event column is evidence text.
EVENT_NAMES = ("processed", "dropped", "delivered", "deferred", "bounce", "blocked", "open", "click", "spamreport",
               "unsubscribe", "group_unsubscribe", "group_resubscribe")


def _shown_lookup_sql(table: str, col: str, plain: str) -> str:
    """SQL for the value of ``col`` as the reports show it: NULL and a value for which the condition ``plain`` holds
    as they are, any other value as the lookup table ``table`` (raw, shown; see shown_texts) shows it. A value the
    lookup does not hold is withheld, never shown as written."""
    return (f"CASE WHEN {col} IS NULL OR {plain} THEN {col} ELSE coalesce((SELECT any_value(vk_s.shown) FROM {table} "
            f"vk_s WHERE vk_s.raw = {col}), '{ADDRESS_WITHHELD}') END")


def ip_shown_sql(col: str) -> str:
    """SQL for an originating_ip or outbound_ip value as the reports show it: a value that can be a plain IP address
    (hex digits, ':' and '.') as it is, any other value (evidence text, an address with a zone suffix) as vk_ip_shown
    holds it (built by prepare with shown_texts)."""
    return _shown_lookup_sql("vk_ip_shown", col, f"regexp_full_match({col}, '[0-9A-Fa-f:.]*')")


def text_shown_sql(col: str) -> str:
    """SQL for a short evidence text next to an IP address (outbound_ip_type) as the reports show it: every value
    other than '' through vk_ip_shown."""
    return _shown_lookup_sql("vk_ip_shown", col, f"{col} = ''")


def event_shown_sql(col: str) -> str:
    """SQL for a value of the event column as the reports show it: SendGrid's event names (EVENT_NAMES) and '' as
    they are, any other value as vk_event_shown holds it (built by prepare with shown_texts)."""
    known = ", ".join("'" + n + "'" for n in EVENT_NAMES)
    return _shown_lookup_sql("vk_event_shown", col, f"{col} IN ('', {known})")


def shown_texts(con, table: str, values) -> None:
    """The lookup table ``table`` (raw, shown) for evidence texts that are shown as values: each distinct value of
    ``values`` with its e-mail-like text in every form the privacy module reads, and recipient addresses, replaced
    with <email> and recipient names masked, or ADDRESS_WITHHELD when a recipient address would still show, as it
    is or cut to a length a report shows text at (_redact_tree). Needs the recipient name set of prepare()."""
    names = recipient_names(con)
    gate, keys = names.gate(), names.keys
    vals = sorted({v for v in values if v})
    _json_table(con, table, {"raw": vals, "shown": [_redact_tree(v, gate, keys=keys) for v in vals]})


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
    """The parsed activity exports (CSV or JSON)."""
    from valkyrie_ir.sendgrid import sources
    return [e for e in case.evidence if sources.is_activity_entry(e)]


def _event_entries(case: Case) -> list[dict]:
    """Every parsed evidence entry whose records are analyzed as activity: the activity exports, and pack evidence
    whose records the pack projects into vk_event (Email Logs message details, for example). Records of the pack
    evidence lie in time no export covers."""
    from valkyrie_ir.sendgrid import sources
    return [e for e in case.evidence if sources.is_event_entry(e)]


def _pack_entries(case: Case, pack) -> list[dict]:
    return [e for e in case.evidence if e.get("role") == "parsed" and e.get("source_type") in pack.SOURCE_TYPES]


def _takes_connection(fn) -> bool:
    """Whether a pack's projection_sql takes the store connection after the case (two positional parameters, or
    *args)."""
    import inspect
    try:
        params = list(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError):
        return False
    positional = [p for p in params if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    return len(positional) >= 2 or any(p.kind is p.VAR_POSITIONAL for p in params)


def _projections(case: Case, con) -> list[str]:
    """The projection SELECTs of the packs that have evidence in the case, cast to sg_event's columns."""
    from valkyrie_ir.sendgrid import sources
    out = []
    for p in sources.packs():
        fn = getattr(p, "projection_sql", None)
        if fn is not None and _pack_entries(case, p):
            # a pack that names a second parameter gets the store connection (to prepare tables its SELECT reads)
            sql = fn(case, con) if con is not None and _takes_connection(fn) else fn(case)
            if sql:
                out.append(sources.cast_projection(sql))
    return out


def _pack_recipient_sql(case: Case) -> list[str]:
    """Per pack with evidence in the case: a SELECT of the recipient addresses its tables hold for that evidence."""
    from valkyrie_ir.sendgrid import sources
    out = []
    for p in sources.packs():
        fn = getattr(p, "recipient_sql", None)
        if fn is not None and _pack_entries(case, p):
            sql = fn()
            if sql:
                out.append(sql)
    return out


def sending_window(case: Case, con, a: dict) -> tuple[datetime, datetime, str] | None:
    """The sending window that leads and times are placed by: the first to the last 'processed' event of the analyzed
    records that have a copy in an activity export (pack evidence of earlier, ordinary sending, such as Email Logs
    message details, would otherwise widen it to the whole evidence); without an activity export, or when no activity
    export holds a 'processed' event (an export filtered to other events), of every analyzed record. (lo, hi, basis),
    or None when no analyzed record holds a 'processed' event. ``a`` is the analysis so far (its summary)."""
    act = [e["evidence_id"] for e in _activity_entries(case)]
    if act:
        lo, hi = con.execute(f"""SELECT min(s.ts_utc), max(s.ts_utc) FROM sg_ev s JOIN vk_keep k USING (evidence_id,
                                                                                                   ordinal)
                                 WHERE s.event = 'processed' AND s.ts_utc IS NOT NULL
                                       AND list_has_any(k.evs, [{', '.join(map(str, act))}]::INTEGER[])""").fetchone()
        if lo is not None:
            return lo, hi, "the activity exports"
    c = (a.get("summary") or {}).get("citations") or {}
    lo = (c.get("first_processed") or {}).get("ts_utc")
    hi = (c.get("last_processed") or {}).get("ts_utc")
    if not lo or not hi:
        return None
    return (_parse_iso_us(lo), _parse_iso_us(hi),
            "every analyzed record (" + ("no activity export holds a 'processed' event" if act
                                         else "the case holds no activity export") + ")")


def rejected_records(entry: dict, lines: int, rows: int) -> int:
    """The rejected records of an activity export in the store, given the distinct lines and the rows sg_reject
    holds for it. A CSV record the reader rejects for several reasons has one row per reason on one line; an export
    in JSON has one row per rejected record, and several rejected records can stand on one line."""
    return rows if entry.get("source_type") == "sendgrid-activity-json" else lines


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
    """Per activity export (and per pack evidence whose records join the analysis): whether it is matched on
    canonical fields (it has an event and a recipient column; the intake requires a timestamp), whether it has a
    message_id column, the DEDUP_FIELDS it has, and the rank of its SHA-256 among them (a tie-break that does not
    depend on the intake order)."""
    act = _event_entries(case)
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
    are matched only on records identical in every field (same column names and values). Pack evidence whose
    records join the analysis (Email Logs message details, for example) is matched like an export."""
    act = _event_entries(case)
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
            f"second hold no two different values in it. The analyzed record takes each field from the copy that "
            f"fills it. A copy timed to the whole second (or a coarser unit) is paired one to one, in time order, "
            f"with the finer copies in other exports that its export's times, truncated or rounded to the nearest "
            f"unit, write with that time, and takes their second")
    if no_mid:
        note += (f". Evidence {ids(no_mid)} {'has' if len(no_mid) == 1 else 'have'} no message_id column: a record "
                 f"there takes the message ID of the copies in another export with the same event and recipient at "
                 f"the same time whose other fields agree, when they name one message (section 1 counts the records "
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


# Timestamp precisions coarser than milliseconds, as PREC_RANK: the unit's name (for date_trunc) and length in µs.
TIME_LEVELS = {2: ("second", 1_000_000), 3: ("minute", 60_000_000), 4: ("hour", 3_600_000_000),
               5: ("day", 86_400_000_000)}
LEVEL_WORDS = {2: "second", 3: "minute", 4: "hour", 5: "day"}


def _slot_sql(col: str, lvl: int, mode: str) -> str:
    """SQL: the time ``col`` as an export timed to TIME_LEVELS[lvl] writes it, truncated or rounded (``mode``)."""
    name, u = TIME_LEVELS[lvl]
    return (f"date_trunc('{name}', {col} + to_microseconds({u // 2}))" if mode == "round"
            else f"date_trunc('{name}', {col})")


def _time_modes(con) -> dict[tuple[int, int], dict]:
    """Per export and timestamp precision coarser than milliseconds that it holds (whole seconds, minutes, hours or
    days; vk_k0.lvl): whether its times are truncated to that unit or rounded to the nearest. Told from the copies of
    its records in exports with finer times: a copy in the upper half of a unit (at half a second or later, for whole
    seconds) is written in that unit when truncated and in the next one when rounded. Copies of an event, recipient
    and message ID (or, for a record without a message ID, event and recipient) that each export holds once decide;
    when there are none, those alone with their key in their unit on both sides do. Without either, or with as many
    for each, the times are read as truncated. Returns {(evidence_id, lvl): {"mode", "truncated", "rounded"}} (the
    deciding counts) and keeps the modes in vk_mode."""
    have = con.execute("SELECT DISTINCT evidence_id, lvl FROM vk_k0 WHERE lvl BETWEEN 2 AND 5 AND k_traw = '' "
                       "ORDER BY 1, 2").fetchall()
    votes = {k: {"once": [0, 0], "unit": [0, 0]} for k in have}
    for lvl in sorted({lv for _, lv in have}):
        name, u = TIME_LEVELS[lvl]
        upper = f"((epoch_us(ts) % {u}) + {u}) % {u} >= {u // 2}"
        prev = f"c.ts - to_microseconds({u})"
        for kind, by in (("once", ""), ("unit", ", ts")):
            fby = "" if kind == "once" else ", date_trunc('{name}', ts)".format(name=name)
            for ce, d, n in con.execute(f"""
                    WITH c AS (SELECT evidence_id AS ce, k_event, k_email, m0, min(ts) AS ts FROM vk_k0
                               WHERE lvl = {lvl} AND k_traw = '' GROUP BY evidence_id, k_event, k_email, m0{by}
                               HAVING count(*) = 1),
                         fm AS (SELECT evidence_id AS fe, k_event, k_email, m0, min(ts) AS ts FROM vk_k0
                                WHERE lvl < {lvl} AND k_traw = '' AND m0 <> ''
                                GROUP BY evidence_id, k_event, k_email, m0{fby} HAVING count(*) = 1),
                         fn AS (SELECT evidence_id AS fe, k_event, k_email, min(ts) AS ts FROM vk_k0
                                WHERE lvl < {lvl} AND k_traw = ''
                                GROUP BY evidence_id, k_event, k_email{fby} HAVING count(*) = 1),
                         um AS (SELECT *, date_trunc('{name}', ts) AS sl FROM fm WHERE {upper}),
                         un AS (SELECT *, date_trunc('{name}', ts) AS sl FROM fn WHERE {upper}),
                         v AS (SELECT c.ce, 0 AS d FROM c JOIN um f ON f.k_event = c.k_event
                                    AND f.k_email = c.k_email AND f.m0 = c.m0 AND f.sl = c.ts
                               WHERE c.m0 <> '' AND f.fe <> c.ce
                               UNION ALL
                               SELECT c.ce, 1 FROM c JOIN um f ON f.k_event = c.k_event
                                    AND f.k_email = c.k_email AND f.m0 = c.m0 AND f.sl = {prev}
                               WHERE c.m0 <> '' AND f.fe <> c.ce
                               UNION ALL
                               SELECT c.ce, 0 FROM c JOIN un f ON f.k_event = c.k_event
                                    AND f.k_email = c.k_email AND f.sl = c.ts WHERE c.m0 = '' AND f.fe <> c.ce
                               UNION ALL
                               SELECT c.ce, 1 FROM c JOIN un f ON f.k_event = c.k_event
                                    AND f.k_email = c.k_email AND f.sl = {prev} WHERE c.m0 = '' AND f.fe <> c.ce)
                    SELECT ce, d, count(*) FROM v GROUP BY 1, 2""").fetchall():
                votes[(ce, lvl)][kind][d] = n
    out = {}
    for k, v in votes.items():
        t, r = v["once"] if any(v["once"]) else v["unit"]
        out[k] = {"mode": "round" if r > t else "trunc", "truncated": t, "rounded": r}
    con.execute("CREATE OR REPLACE TEMP TABLE vk_mode (evidence_id INTEGER, lvl INTEGER, mode VARCHAR, "
                "voted BOOLEAN)")
    if out:
        con.executemany("INSERT INTO vk_mode VALUES (?, ?, ?, ?)",
                        [[e, lv, m["mode"], bool(m["truncated"] or m["rounded"])] for (e, lv), m in out.items()])
    return out


def _note_time_modes(dedup: dict, modes: dict) -> None:
    """Say in ``dedup`` (note and exports) how the coarse times of each export were read."""
    by_e: dict[int, list[str]] = {}
    for (e, lvl), m in sorted(modes.items()):
        unit = LEVEL_WORDS[lvl]
        if m["truncated"] or m["rounded"]:
            how = (f"{'rounded to the nearest' if m['mode'] == 'round' else 'truncated to the'} {unit} "
                   f"({m['rounded']:,} copy(ies) elsewhere read as rounded, {m['truncated']:,} as truncated)")
        else:
            how = f"read as truncated to the {unit} (no copy elsewhere tells rounded from truncated)"
        by_e.setdefault(e, []).append(how)
    for x in dedup.get("exports") or []:
        if x["evidence_id"] in by_e:
            x["coarse_times"] = "; ".join(by_e[x["evidence_id"]])
    rounded = sorted({e for (e, _), m in modes.items() if m["mode"] == "round"})
    if rounded:
        dedup["note"] += (f". Evidence {', '.join(map(str, rounded))} {'writes' if len(rounded) == 1 else 'write'} "
                          f"times rounded to the nearest unit (the copies in exports with finer times show it): each "
                          f"such record is paired one to one, in time order, with the copies that round to its time")


def _borrow_message_ids(con, F: list[str], modes: dict) -> None:
    """vk_p1 (evidence_id, ordinal, k_mid): for each record of an export without a message_id column, the message ID
    of the records of other exports with the same event and recipient at the same time whose other filled fields
    agree with it, when they name exactly one message. The same time: the same second when both are timed finer
    than a second; otherwise the finer record's time as the coarser one's export writes it (truncated or rounded to
    its unit) equals the coarser one's; two records timed to the same unit only when their exports write it the same
    way."""
    combos = sorted({(lvl, m["mode"]) for (_, lvl), m in modes.items()})
    sel = "k.evidence_id AS e, k.ordinal AS o, k.k_event, k.k_email, k.m0"
    mode = "coalesce(d.mode, 'f')"
    base = ("FROM vk_k0 k LEFT JOIN vk_mode d ON d.evidence_id = k.evidence_id AND d.lvl = k.lvl "
            "WHERE k.k_traw = '' AND {w}")
    own = f"SELECT {sel}, k.lvl AS lv, {mode} AS md, CASE WHEN k.lvl < 2 THEN k.t0 ELSE k.ts END AS sl {base}"
    probe = " UNION ALL ".join(
        f"SELECT {sel}, {lvl} AS lv, '{m}' AS md, {_slot_sql('k.ts', lvl, m)} AS sl FROM vk_k0 k "
        f"WHERE k.k_traw = '' AND k.lvl < {lvl} AND {{w}}" for lvl, m in combos)
    yw, xw = "NOT k.has_mid AND k.m0 = ''", "k.m0 <> '' AND (k.k_event, k.k_email) IN (SELECT * FROM vk_yk)"
    con.execute("CREATE OR REPLACE TEMP TABLE vk_yk AS SELECT DISTINCT k_event, k_email FROM vk_k0 "
                "WHERE NOT has_mid AND m0 = '' AND k_traw = ''")
    con.execute(f"CREATE OR REPLACE TEMP TABLE vk_yo AS {own.format(w=yw)}")
    con.execute(f"CREATE OR REPLACE TEMP TABLE vk_xo AS {own.format(w=xw)}")
    pairs = ["SELECT y.e, y.o, x.e AS xe, x.o AS xo, x.m0 FROM vk_yo y JOIN vk_xo x "
             "USING (k_event, k_email, lv, md, sl) WHERE x.e <> y.e"]
    if combos:
        con.execute(f"CREATE OR REPLACE TEMP TABLE vk_yp AS {probe.format(w=yw)}")
        con.execute(f"CREATE OR REPLACE TEMP TABLE vk_xp AS {probe.format(w=xw)}")
        pairs += ["SELECT y.e, y.o, x.e AS xe, x.o AS xo, x.m0 FROM vk_yo y JOIN vk_xp x "
                  "USING (k_event, k_email, lv, md, sl) WHERE x.e <> y.e",
                  "SELECT y.e, y.o, x.e AS xe, x.o AS xo, x.m0 FROM vk_yp y JOIN vk_xo x "
                  "USING (k_event, k_email, lv, md, sl) WHERE x.e <> y.e"]
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_p1 AS
        SELECT c.e AS evidence_id, c.o AS ordinal, min(c.m0) AS k_mid
        FROM ({' UNION ALL '.join(pairs)}) c
             JOIN vk_k0 y ON y.evidence_id = c.e AND y.ordinal = c.o
             JOIN vk_k0 x ON x.evidence_id = c.xe AND x.ordinal = c.xo
        WHERE {_compat('x', 'y', F)}
        GROUP BY 1, 2 HAVING count(DISTINCT c.m0) = 1""")
    for t in ("vk_yk", "vk_yo", "vk_xo", "vk_yp", "vk_xp"):
        con.execute(f"DROP TABLE IF EXISTS {t}")


def _pair_coarse_times(con, modes: dict) -> None:
    """In vk_k1, give each record timed coarser than milliseconds (with a message ID, its own or borrowed) the second
    of the copy it is paired with in an export with finer times, so that it is matched with that copy. Per precision
    from the finest: the records of one message, event and recipient that the export writes with one time are paired
    one to one, in time order, with the finer records of each other export that its truncation or rounding (see
    _time_modes) writes with that time; a record takes the second of its partners when they agree on it. Whole
    seconds truncated need no pairing: their second is the finer copy's."""
    for lvl, mode in sorted({(lvl, m["mode"]) for (_, lvl), m in modes.items()}):
        if lvl == 2 and mode == "trunc":
            continue
        sl = _slot_sql("k.ts", lvl, mode)
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE vk_p2 AS
            WITH c AS (SELECT k.evidence_id AS e, k.ordinal AS o, k.k_event, k.k_email, k.k_mid, k.ts,
                              row_number() OVER (PARTITION BY k.evidence_id, k.k_event, k.k_email, k.k_mid, k.ts
                                                 ORDER BY k.ordinal) AS n
                       FROM vk_k1 k JOIN vk_mode d ON d.evidence_id = k.evidence_id AND d.lvl = k.lvl
                       WHERE k.lvl = {lvl} AND d.mode = '{mode}' AND k.k_mid <> '' AND k.k_traw = ''),
                 ck AS (SELECT DISTINCT k_event, k_email, k_mid FROM c),
                 f AS (SELECT k.evidence_id AS e, k.k_event, k.k_email, k.k_mid, {sl} AS sl, k.k_t,
                              row_number() OVER (PARTITION BY k.evidence_id, k.k_event, k.k_email, k.k_mid, {sl}
                                                 ORDER BY k.ts, k.ordinal) AS n
                       FROM vk_k1 k SEMI JOIN ck USING (k_event, k_email, k_mid)
                       WHERE k.lvl < {lvl} AND k.k_mid <> '' AND k.k_traw = '')
            SELECT c.e AS evidence_id, c.o AS ordinal, min(f.k_t) AS k_t
            FROM c JOIN f ON f.k_event = c.k_event AND f.k_email = c.k_email AND f.k_mid = c.k_mid AND f.sl = c.ts
                             AND f.n = c.n AND f.e <> c.e
            GROUP BY 1, 2 HAVING count(DISTINCT f.k_t) = 1""")
        con.execute("""CREATE OR REPLACE TEMP TABLE vk_k1 AS
                       SELECT k.* REPLACE (coalesce(p.k_t, k.k_t) AS k_t)
                       FROM vk_k1 k LEFT JOIN vk_p2 p USING (evidence_id, ordinal)""")
        con.execute("DROP TABLE IF EXISTS vk_p2")


def _dedup(case: Case, con, dedup: dict) -> None:
    """Match the copies of one record across exports. Builds vk_dup (evidence_id, ordinal, dup_of_evidence_id: the
    copies left out), vk_keep (evidence_id, ordinal, evs: the exports holding a copy, minprec: the finest timestamp
    precision among the copies, as PREC_RANK), vk_copy (evidence_id, ordinal, se, so: every copy of the canonical
    exports with the analyzed record it belongs to), vk_mode (see _time_modes) and sg_ev, the analyzed records, each
    with every field merged from its copies.

    Canonical matching, between exports with an event and a recipient column:
    - The key is event, message ID, recipient and time truncated to the second.
    - A record of an export without a message_id column takes the message ID of the records in other exports with
      the same event and recipient at the same time whose other filled fields agree with it, when they name exactly
      one message (_borrow_message_ids); otherwise it keeps none and is not matched with them (cross_file counts it).
    - A record timed coarser than milliseconds (whole seconds rounded to the nearest, minutes, hours, days) takes the
      second of the finer copy it is paired with one to one (_time_modes, _pair_coarse_times).
    - Within the key, the other fields any of the exports has are compared. Per key held by several exports, a field
      whose filled values are all the same is compared as that value in every copy (empty values and missing
      columns included) and the analyzed record takes that value; a field holding two or more different filled
      values is compared as written, so the copies that differ are kept apart (and counted as conflicts).
    - The n-th copy of a key in one export matches the n-th copy in another, so records repeated inside one export
      are all kept.
    The copy kept for citation is the one with the finest timestamp, then the most filled fields, then the export
    with the lowest SHA-256, then the lowest record number, so the analyzed records do not depend on the order the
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
                   e.ts_parsed AS ts, {prec} AS prec, CASE WHEN {prec} < 2 THEN 1 ELSE {prec} END AS lvl,
                   {filled} AS filled, i.sha_rank, i.colmask, i.has_mid{vsel}
            FROM vk_event e JOIN vk_evinfo i USING (evidence_id) WHERE i.canonical""")
        modes = _time_modes(con)
        _note_time_modes(dedup, modes)
        if any(c["canonical"] and not c["has_mid"] for c in cls):
            _borrow_message_ids(con, F, modes)
        else:
            con.execute("CREATE OR REPLACE TEMP TABLE vk_p1 (evidence_id INTEGER, ordinal BIGINT, k_mid VARCHAR)")
        con.execute("""CREATE OR REPLACE TEMP TABLE vk_k1 AS
                       SELECT k.* EXCLUDE (m0, t0), coalesce(r.k_mid, k.m0) AS k_mid, k.t0 AS k_t
                       FROM vk_k0 k LEFT JOIN vk_p1 r USING (evidence_id, ordinal)""")
        con.execute("DROP TABLE IF EXISTS vk_k0")
        con.execute("DROP TABLE IF EXISTS vk_p1")
        _pair_coarse_times(con, modes)
        keys = ["k_event", "k_mid", "k_email", "k_t", "k_traw"]
        kl = ", ".join(keys)
        allk = ", ".join(keys + [f"k_{f}" for f in F])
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
        # Every copy with the analyzed record (set) it belongs to, for unmatched_copies.
        con.execute("""CREATE OR REPLACE TEMP TABLE vk_copy AS
                       SELECT m.evidence_id, m.ordinal, s.kept_e AS se, s.kept_o AS so
                       FROM vk_m m JOIN vk_set s USING (kid, occ)""")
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
    ``fold`` (an expression in vk_t), whose neighboring characters (or the start or end of the text) do not match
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
    """Macros that replace a recipient domain or organization name in a subject template (see rep_macro). A
    placeholder that a replacement cut into ('<<rcpt-org>>' when the organization label is 'email') is restored."""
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


def _recipients(con, source: str = "sg_ev", extra=()) -> privacy.Names:
    """vk_rcpt_norm: every recipient value with its normalized address (addr: NFKC, case folded, see
    privacy.address), the key it is compared on (akey: addr with its domain in IDNA ASCII form, so 'xn--' and
    Unicode spellings match; bkey: akey without a '+tag'), its mailbox name (lp), domain (rdom, ASCII form),
    organization domain (org), whether that is a consumer or ISP mailbox domain, and its number in the recipient name
    set (rid). vk_recipients: the distinct keys. Returns the recipient name set."""
    from valkyrie_ir import knowledge
    # ``extra``: SELECTs of the recipient addresses that packs hold outside the analyzed records (the recipients of
    # Email Logs search messages, for example), so that they are masked and looked for like any other.
    union = "".join(f" UNION SELECT email FROM ({q})" for q in extra)
    emails = [r[0] for r in con.execute(f"SELECT DISTINCT email FROM (SELECT email FROM {source}{union}) "
                                        f"WHERE email <> '' ORDER BY 1").fetchall()]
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
        if at and lp:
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
    from valkyrie_ir import knowledge, store
    from valkyrie_ir.sendgrid import sources
    have = store.existing_tables(con)
    extra = [p.recipient_sql() for p in sources.packs()
             if getattr(p, "recipient_sql", None) is not None and set(p.TABLES) <= have]
    names = _recipients(con, "sg_event", [q for q in extra if q])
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
    """(value, recipient numbers, their organization domains other than consumer mailbox domains) for every distinct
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
    """The local part ``lp`` (normalized) as written in the From value ``fn`` (NFC), so that a name in a word written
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
    """vk_from_map: one row per distinct From value. addr: the address normalized as recipient addresses are (its
    domain as written); akey, bkey: as for recipients; fdom: its domain (ASCII form); is_recipient: the address is
    also a recipient address anywhere in the case (shown as '<recipient address>@domain', or withheld where it is
    the record's own recipient). Otherwise the local part is shown masked like a text (privacy.Names.local_part: the
    From domain counts as a domain the local part names; '<masked>' when some evidence has no recipient column):
    lp_shown, lp_low (normalized, for the sender key). The From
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
    return " ".join(_COARSE.sub("#", privacy.normalize(s)).split())


def _texts(con, names: privacy.Names) -> None:
    """Subjects, bounce and deferral reasons and link hosts, masked once per distinct value over every record that
    holds it (privacy.Names.mask), so that each value has one masked form in every output. For subjects, the
    organization domains that decide where 1- and 2-character mailbox names are masked are those of every subject
    that is the same with its numbers read as one (_coarse).

    vk_subject(subject, redacted, redacted_lower, all_own): the subject as shown and normalized (lower case, NFKC),
    and whether every recipient it was sent to has their own name in it (a personalized subject rather than a word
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
    from valkyrie_ir.sendgrid import sources
    act, sts = _activity_entries(case), _stats_entries(case)
    # vk_ids: the activity exports, the statistics files and every pack's evidence (its projected records).
    packed = [e for p in sources.packs() for e in _pack_entries(case, p)]
    con.execute("CREATE OR REPLACE TEMP TABLE vk_ids (evidence_id INTEGER, ts_lo TIMESTAMP, ts_hi TIMESTAMP)")
    if act + sts + packed:
        con.executemany("INSERT INTO vk_ids VALUES (?, ?, ?)",
                        [[e["evidence_id"], *_plausible_range(e)] for e in act + sts + packed])
    counts = dict(con.execute("SELECT evidence_id, count(*) FROM sg_event GROUP BY 1").fetchall())
    rejects = {r[0]: r[1:] for r in con.execute("SELECT evidence_id, count(DISTINCT line), count(*) FROM sg_reject "
                                                 "GROUP BY 1").fetchall()}
    stats = dict(con.execute("SELECT evidence_id, count(*) FROM sg_stats GROUP BY 1").fetchall())
    problems = []
    for e in act:
        eid = e["evidence_id"]
        if counts.get(eid, 0) != e.get("records_parsed"):
            problems.append(f"evidence {eid}: store has {counts.get(eid, 0):,} records, manifest says "
                            f"{e.get('records_parsed'):,}")
        nrej = rejected_records(e, *rejects.get(eid, (0, 0)))
        if nrej != e.get("records_rejected", 0):
            problems.append(f"evidence {eid}: store has {nrej:,} rejected records, manifest says "
                            f"{e.get('records_rejected', 0):,}")
    for e in sts:
        if stats.get(e["evidence_id"], 0) != e.get("stats_rows", 0):
            problems.append(f"evidence {e['evidence_id']}: store has {stats.get(e['evidence_id'], 0):,} statistics "
                            f"values, manifest says {e.get('stats_rows', 0):,}")
    for p in sources.packs():
        mine = _pack_entries(case, p)
        check = getattr(p, "check_store", None)
        if mine and check is not None:
            problems += check(con, mine)
    # Rows under parsed evidence of a source type that never writes their table (sg_event rows under a Stats API
    # entry, for example) would join the analysis unchecked.
    from valkyrie_ir import store
    problems += store.misplaced_problems(con, [e for e in case.evidence if e.get("role") == "parsed"])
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
    # ts_utc is the usable time (NULL when implausible); ts_parsed is what the timestamp reads as. The records are
    # those of sg_event and of every pack's projection (sources.EVENT_COLUMNS); with a projection they are copied
    # into a temp table once, since every later step reads them.
    projections = _projections(case, con)
    events = " UNION ALL BY NAME ".join(["SELECT * FROM sg_event"] + projections)
    for kind in ("VIEW", "TABLE"):   # a view (no projection) or a table from an earlier run on this connection
        try:
            con.execute(f"DROP {kind} IF EXISTS temp.vk_event")
        except Exception:   # noqa: BLE001 - DuckDB refuses to drop an object of the other kind
            pass
    con.execute(f"""CREATE TEMP {'TABLE' if projections else 'VIEW'} vk_event AS
                    SELECT e.* REPLACE (CASE WHEN e.ts_utc >= i.ts_lo AND e.ts_utc < i.ts_hi
                                             THEN e.ts_utc END AS ts_utc),
                           coalesce(e.ts_utc, r.ts) AS ts_parsed
                    FROM ({events}) e JOIN vk_ids i USING (evidence_id)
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
    _mask_macros(con)
    # Words too common to treat as an organization name when they appear in a subject (see targeting.build).
    from valkyrie_ir import knowledge
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_common AS
                   SELECT DISTINCT unnest(from_json(?, '["VARCHAR"]')) AS w""",
                [json.dumps(sorted(knowledge.common_words()), ensure_ascii=True)])
    # Recipients and their name set; From values, subjects, reasons and link hosts masked by lookup in it.
    names = _recipients(con, extra=_pack_recipient_sql(case))
    names.unchecked = tuple(privacy.missing_recipient_column(case))
    _NAMES[id(con)] = names
    _senders(con, names)
    _texts(con, names)
    # Values shown as they are when plain (an IP address, a SendGrid event name) and through a lookup otherwise.
    known = ", ".join("'" + n + "'" for n in EVENT_NAMES)
    shown_texts(con, "vk_ip_shown", (r[0] for r in con.execute("""
        SELECT DISTINCT v FROM (SELECT originating_ip AS v FROM vk_event UNION ALL SELECT outbound_ip FROM vk_event)
        WHERE v <> '' AND NOT regexp_full_match(v, '[0-9A-Fa-f:.]*')
        UNION SELECT DISTINCT outbound_ip_type FROM vk_event WHERE outbound_ip_type <> ''""").fetchall()))
    shown_texts(con, "vk_event_shown", (r[0] for r in con.execute(
        f"SELECT DISTINCT event FROM vk_event WHERE event NOT IN ('', {known})").fetchall()))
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
    """For each canonical field: in all, some or none of the evidence whose records are analyzed (the parsed
    activity exports and the pack evidence that joins them), by column mapping."""
    act = _event_entries(case)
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
    rejects = _rows(con, """SELECT line, list(DISTINCT error_type ORDER BY error_type) AS errors, count(*) AS n
                            FROM vk_reject WHERE evidence_id = ? GROUP BY line ORDER BY line""", [eid])
    rejected = rejected_records(entry, len(rejects), sum(r["n"] for r in rejects))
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
        numbers = ("record numbers" if str(entry.get("reject_line_numbers") or "").startswith("record numbers")
                   else "line numbers")
        kept = (f"the first {REJECT_TEXT_KEPT:,} characters of their text are"
                if entry.get("source_type") == "sendgrid-activity-json" else "their text, up to DuckDB's limit, is")
        findings.append(f"{rejected:,} record(s) could not be parsed and are excluded from analysis; their {numbers} "
                        f"are listed in §3 and {kept} kept in table sg_reject.")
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
    out["field_population"] = field_population(con, eid, entry.get("column_map"))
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


def field_population(con, eid: int, mapped=None) -> list[dict]:
    """Per event type, how many records fill each field. A field the export maps (``mapped``, its column_map) is
    present, with the records that lack its key counted as ``absent`` when there are any (a JSON record can lack a
    key; a CSV record always has its cell); a field it does not map is not in the export."""
    cols = ", ".join(
        f"count(*) FILTER (WHERE {f} <> '') AS {f}_populated, count(*) FILTER (WHERE {f} = '') AS {f}_empty, "
        f"count(*) FILTER (WHERE {f} IS NULL) AS {f}_absent" for f in POP_FIELDS)
    # A record without an event in an export that maps one (a JSON record can lack the key) is not a missing column.
    no_event = "(no event in the record)" if mapped is not None and "event" in mapped else "(no event column)"
    rows = _rows(con, f"""SELECT coalesce({event_shown_sql('event')}, ?) AS event, count(*) AS records, {cols}
                          FROM vk_event WHERE evidence_id = ? GROUP BY 1 ORDER BY records DESC, 1""",
                 [no_event, eid])
    out = []
    for r in rows:
        fields = {}
        for f in POP_FIELDS:
            absent = r[f"{f}_absent"]
            if (f not in mapped) if mapped is not None else (absent == r["records"]):
                fields[f] = {"state": "not_in_export"}
            else:
                fields[f] = {"state": "present", "populated": r[f"{f}_populated"], "empty": r[f"{f}_empty"],
                             **({"absent": absent} if absent else {})}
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


def _copy_spans(con, table: str, where: str) -> None:
    """``table``: the copies in vk_copy of the analyzed records (in vk_nm_s) matching ``where``, each with its export
    (ce), its time in µs (us), its precision as vk_k0.lvl and the span [lo, hi) in µs its time can stand for: its
    own unit for a time finer than a second; for a coarser one, the unit after it when its export truncates, the half
    units around it when it rounds, and both when that could not be told (vk_mode)."""
    prec = PREC_RANK.format(c="v.ts_precision")
    lvl = f"CASE WHEN {prec} < 2 THEN 1 ELSE {prec} END"
    unit = "CASE c.lvl " + " ".join(f"WHEN {k} THEN {u}" for k, (_, u) in TIME_LEVELS.items()) + " END"
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE {table} AS
        WITH c AS (SELECT p.evidence_id AS ce, s.*, epoch_us(v.ts_parsed) AS us, {lvl} AS lvl,
                          {PREC_UNIT_US.format(r=prec)} AS fine_us
                   FROM vk_copy p JOIN vk_nm_s s ON s.se = p.se AND s.so = p.so
                        JOIN vk_event v ON v.evidence_id = p.evidence_id AND v.ordinal = p.ordinal
                   WHERE v.ts_parsed IS NOT NULL AND {where})
        SELECT c.*,
               CASE WHEN c.lvl = 1 THEN c.us WHEN d.mode = 'trunc' AND d.voted THEN c.us
                    ELSE c.us - {unit} // 2 END AS lo,
               CASE WHEN c.lvl = 1 THEN c.us + c.fine_us WHEN d.mode = 'round' THEN c.us + {unit} // 2
                    ELSE c.us + {unit} END AS hi
        FROM c LEFT JOIN vk_mode d ON d.evidence_id = c.ce AND d.lvl = c.lvl
        WHERE c.lvl BETWEEN 1 AND 5""")


def _near_pairs(con, table: str, on: str, extra: str = "true") -> str:
    """SQL: pairs (r, f) of rows of ``table`` (_copy_spans) from different exports and different analyzed records,
    equal in ``on`` (columns), whose spans overlap, with r timed coarser than milliseconds and f no coarser than r,
    and ``extra``. Joined per precision of r on the units its span can meet (for a finer f, the units the span
    covers; for a coarse f, also the unit on either side), so the work grows with the records in a few units of one
    key, not with the records of the key. Coarse pairs are looked for only when two exports hold coarse times."""
    by_lvl = {lvl: set(ces) for lvl, ces in con.execute(
        f"SELECT lvl, list(DISTINCT ce) FROM {table} GROUP BY 1").fetchall()}
    eq = " AND ".join(f"f.{c} = r.{c}" for c in on.split(", "))
    cols = "ce, se, so, us, lo, hi, evs, ev, em, mid"
    parts = []
    for lvl in sorted(x for x in by_lvl if x >= 2):
        u = TIME_LEVELS[lvl][1]
        probes = [(f"unnest(range(lo // {u}, (hi - 1) // {u} + 1))", "lvl = 1")]
        if len(set().union(*(by_lvl.get(x, set()) for x in range(2, lvl + 1)))) > 1:
            probes.append((f"unnest([us // {u} - 1, us // {u}, us // {u} + 1])", f"lvl BETWEEN 2 AND {lvl}"))
        for bk, fw in probes:
            parts.append(f"""
                SELECT r.ce AS re, r.se AS rse, r.so AS rso, r.evs AS revs, f.ce AS fe, f.se AS fse, f.so AS fso,
                       f.evs AS fevs, r.ev, r.em, r.mid AS rmid, f.mid AS fmid
                FROM (SELECT {cols}, {bk} AS bk FROM {table} WHERE lvl = {lvl}) r
                     JOIN (SELECT {cols}, us // {u} AS bk FROM {table} WHERE {fw}) f ON {eq} AND f.bk = r.bk
                WHERE f.ce <> r.ce AND (f.se <> r.se OR f.so <> r.so) AND r.lo < f.hi AND f.lo < r.hi
                      AND {extra}""")
    return " UNION ALL ".join(parts)


def _nm_sets(con, F: list[str], where: str, keys: str) -> None:
    """vk_nm_s: the analyzed records of the canonical exports with a usable time (se, so, ev, em, mid, t, evs and
    their merged v_ fields) that match ``where`` and share ``keys`` with another such record (``keys`` ending in
    'any mid': with one that has no message ID)."""
    vsel = "".join(f", coalesce(e.{f}, '') AS v_{f}" for f in F)
    group = (f"(SELECT {keys} FROM s GROUP BY ALL HAVING count(*) > 1)" if not keys.endswith("any mid") else
             f"(SELECT DISTINCT {keys.rsplit(',', 1)[0]} FROM s WHERE mid = '')")
    on = keys.rsplit(", any mid", 1)[0]
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_nm_s AS
        WITH s AS (SELECT e.evidence_id AS se, e.ordinal AS so, coalesce(e.event, '') AS ev,
                          coalesce(e.email, '') AS em, coalesce(e.message_id, '') AS mid, e.ts_parsed AS t, k.evs{vsel}
                   FROM sg_ev e JOIN vk_keep k USING (evidence_id, ordinal) JOIN vk_evinfo i USING (evidence_id)
                   WHERE i.canonical AND e.ts_parsed IS NOT NULL AND {where})
        SELECT s.* FROM s SEMI JOIN {group} g USING ({on})""")


_PAIR_KEY = ("CASE WHEN p.rse < p.fse OR (p.rse = p.fse AND p.rso < p.fso) THEN [p.rse, p.rso, p.fse, p.fso] "
             "ELSE [p.fse, p.fso, p.rse, p.rso] END")


def _near_by_time(con, F: list[str]) -> list[dict]:
    """The 'near miss' items by time of unmatched_copies."""
    _nm_sets(con, F, "coalesce(e.message_id, '') <> ''", "ev, em, mid")
    _copy_spans(con, "vk_nm_c", "true")
    pairs = _near_pairs(con, "vk_nm_c", "ev, em, mid")
    if not pairs:
        return []
    con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_nm_p AS
                    SELECT p.* FROM ({pairs}) p JOIN vk_nm_s a ON a.se = p.rse AND a.so = p.rso
                         JOIN vk_nm_s b ON b.se = p.fse AND b.so = p.fso
                    WHERE {_compat('a', 'b', F)}""")
    rows = con.execute(f"""
        WITH l AS (SELECT ev, em, rmid AS mid, re AS x, fe AS y, rse AS se, rso AS so FROM vk_nm_p
                   WHERE NOT list_contains(revs, fe)
                   UNION
                   SELECT ev, em, rmid, fe, re, fse, fso FROM vk_nm_p WHERE NOT list_contains(fevs, re)),
             n AS (SELECT ev, em, mid, x, y, count(*) AS n FROM l GROUP BY ALL),
             b AS (SELECT a.ev, a.em, a.mid, a.x AS e1, a.y AS e2, least(a.n, b.n) AS bound
                   FROM n a JOIN n b ON b.ev = a.ev AND b.em = a.em AND b.mid = a.mid AND b.x = a.y AND b.y = a.x
                   WHERE a.x < a.y),
             r AS (SELECT DISTINCT b.e1, b.e2, l.se, l.so FROM b JOIN l ON l.ev = b.ev AND l.em = b.em
                        AND l.mid = b.mid AND least(l.x, l.y) = b.e1 AND greatest(l.x, l.y) = b.e2
                   WHERE b.bound > 0),
             pp AS (SELECT b.e1, b.e2, count(DISTINCT {_PAIR_KEY}) AS pairs
                    FROM b JOIN vk_nm_p p ON p.ev = b.ev AND p.em = b.em AND p.rmid = b.mid
                         AND least(p.re, p.fe) = b.e1 AND greatest(p.re, p.fe) = b.e2
                    WHERE b.bound > 0 GROUP BY 1, 2)
        SELECT b.e1, b.e2, sum(b.bound) AS bound, any_value(pp.pairs), rr.records, rr.lo, rr.hi
        FROM b JOIN pp USING (e1, e2)
             JOIN (SELECT r.e1, r.e2, count(*) AS records, min(s.t) AS lo, max(s.t) AS hi
                   FROM r JOIN vk_nm_s s ON s.se = r.se AND s.so = r.so GROUP BY 1, 2) rr USING (e1, e2)
        WHERE b.bound > 0 GROUP BY b.e1, b.e2, rr.records, rr.lo, rr.hi ORDER BY 1, 2""").fetchall()
    return [{"kind": "near miss", "evidence_ids": [e1, e2], "sides": [[e1], [e2]], "from_utc": _iso(lo),
             "to_utc": _iso(hi), "records": records, "pairs": pairs, "upper_bound": int(bound),
             "reasons": ["the copies' times can stand for the same instant (they differ by up to the unit of the "
                         "coarser timestamp, one second for whole seconds) and they could not be paired one to one"]}
            for e1, e2, bound, pairs, records, lo, hi in rows]


def _near_without_mid(con, F: list[str]) -> list[dict]:
    """The 'near miss' items without message ID of unmatched_copies."""
    _nm_sets(con, F, "true", "ev, em, any mid")
    _copy_spans(con, "vk_nm_c", "p.evidence_id = p.se AND p.ordinal = p.so")   # the copy kept: the finest time
    cond = "(r.mid = '' OR f.mid = '') AND NOT list_has_any(r.evs, f.evs)"
    fine = "SELECT ce, se, so, evs, ev, em, mid, us // 1000000 AS sec FROM vk_nm_c WHERE lvl = 1"
    pairs = [x for x in (_near_pairs(con, "vk_nm_c", "ev, em", cond), f"""
        SELECT r.ce AS re, r.se AS rse, r.so AS rso, r.evs AS revs, f.ce AS fe, f.se AS fse, f.so AS fso,
               f.evs AS fevs, r.ev, r.em, r.mid AS rmid, f.mid AS fmid
        FROM ({fine} AND mid = '') r JOIN ({fine}) f ON f.ev = r.ev AND f.em = r.em AND f.sec = r.sec
        WHERE f.ce <> r.ce AND {cond}""") if x]
    rows = con.execute(f"""
        WITH p AS (SELECT p.*, CASE WHEN p.revs <= p.fevs THEN p.revs ELSE p.fevs END AS s1,
                          CASE WHEN p.revs <= p.fevs THEN p.fevs ELSE p.revs END AS s2
                   FROM ({' UNION ALL '.join(pairs)}) p JOIN vk_nm_s a ON a.se = p.rse AND a.so = p.rso
                        JOIN vk_nm_s b ON b.se = p.fse AND b.so = p.fso
                   WHERE {_compat('a', 'b', F)}),
             r AS (SELECT s1, s2, rse AS se, rso AS so, revs AS evs FROM p
                   UNION SELECT s1, s2, fse, fso, fevs FROM p)
        SELECT g.s1, g.s2, g.pairs, n.records, n.n1, n.n2, n.lo, n.hi
        FROM (SELECT s1, s2, count(DISTINCT {_PAIR_KEY}) AS pairs FROM p GROUP BY 1, 2) g
             JOIN (SELECT r.s1, r.s2, count(*) AS records, count(*) FILTER (WHERE r.evs = r.s1) AS n1,
                          count(*) FILTER (WHERE r.evs = r.s2) AS n2, min(s.t) AS lo, max(s.t) AS hi
                   FROM r JOIN vk_nm_s s ON s.se = r.se AND s.so = r.so GROUP BY 1, 2) n USING (s1, s2)
        ORDER BY g.s1, g.s2""").fetchall()
    return [{"kind": "near miss", "evidence_ids": sorted(set(s1) | set(s2)), "sides": [s1, s2],
             "from_utc": _iso(lo), "to_utc": _iso(hi), "records": records, "pairs": pairs,
             "upper_bound": min(pairs, n1, n2),
             "reasons": ["one copy has no message ID (its export has no message_id column, or the value is empty) "
                         "and the agreeing copies at that time name more than one message, or none"]}
            for s1, s2, pairs, records, n1, n2, lo, hi in rows]


def unmatched_copies(con, case: Case, dedup: dict) -> list[dict]:
    """Records that may be copies of records in another export but were not matched, so both are counted. Each item:
    kind, evidence_ids (the exports involved), sides, from_utc, to_utc, records (the analyzed records concerned),
    pairs, upper_bound (how many records too many the counts can hold) and, for 'near miss', the reasons.

    A copy timed coarser than milliseconds stands for the span of time its truncation or rounding can come from
    (_copy_spans); two copies are near when those spans overlap.
    - 'near miss' by time: analyzed records of exports matched on canonical fields with the same event, recipient and
      message ID and no two different filled values in another field, where a copy of one is near a copy of the
      other, one of them timed coarser than milliseconds. Per event, recipient and message ID and pair of exports R
      and F, the records holding an R copy but none of F that are near an F copy, and those holding an F copy but none
      of R that are near an R copy, can be copies of each other paired wrongly or not at all; the smaller of the two
      numbers is how many too many the counts can hold. (Two records that hold different values are counted in
      same_event_in_several_files_after_dedup instead.)
    - 'near miss' without message ID: an analyzed record without a message ID (an export without the column, whose
      agreeing copies name more than one message, or an empty value) and one of another export (no export holding
      both) with the same event and recipient and no two different filled values, in the same second when both are
      timed finer than a second, otherwise near.
    - 'not comparable': records of an export without an event or a recipient column (or, when fewer than two
      exports have both, of any export) in the time another export also holds records, when neither holds the
      other's: they are matched only when identical in every field. The upper bound is the smaller of the two
      exports' counts there."""
    cls = {c["evidence_id"]: c for c in _match_classes(case)}
    out = []
    if dedup["basis"] == "canonical":
        F = [f for f in OTHER_FIELDS if any(f in c["cols"] for c in cls.values() if c["canonical"])]
        out += _near_by_time(con, F) + _near_without_mid(con, F)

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


def _unmatched_findings(coverage: list[dict], unmatched: list[dict], case: Case) -> list[dict]:
    """Add a finding on each unmatched_copies item to the coverage of the export(s) that cause it: an export
    without a message_id column or timed to the whole second (or coarser) for a near miss, an export without an
    event or recipient column for records that are not comparable. A finding on pack evidence (which has no
    coverage entry) is returned as a section 1 item."""
    cov = {c["evidence_id"]: c for c in coverage}
    cls = {c["evidence_id"]: c for c in _match_classes(case)}
    entries = {e["evidence_id"]: e for e in _event_entries(case)}
    items: list[dict] = []

    class _Findings:
        def __init__(self, eid):
            self.eid = eid

        def append(self, text: str) -> None:
            items.append({"text": f"Evidence {self.eid}: " + text.replace("this export", "this evidence"),
                          "attention": True})
    by_id = {i: (cov[i] if i in cov else {"findings": _Findings(i)}) for i in entries}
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
    return items


def cross_file(con, case: Case, coverage: list[dict], dedup: dict) -> dict:
    dup = _rows(con, """SELECT evidence_id, dup_of_evidence_id AS duplicate_of_evidence_id, count(*) AS records
                        FROM vk_dup GROUP BY 1, 2 ORDER BY 1, 2""")
    within = con.execute("""SELECT coalesce(sum(n - 1), 0) FROM (SELECT count(*) AS n FROM vk_event
                            GROUP BY evidence_id, row_sha256 HAVING count(*) > 1)""").fetchone()[0]
    # Analyzed records of one message, event, second and recipient whose copies come from different exports (no
    # export holds both): copies kept apart because they hold different values.
    semantic = 0 if len(_event_entries(case)) < 2 else con.execute("""
        WITH s AS (SELECT e.evidence_id, e.ordinal, e.message_id, e.event, date_trunc('second', e.ts_utc) AS sec,
                          e.email, k.evs
                   FROM sg_ev e JOIN vk_keep k USING (evidence_id, ordinal)
                   WHERE e.message_id <> '' AND e.ts_utc IS NOT NULL),
             d AS (SELECT message_id, event, sec, email FROM s GROUP BY ALL HAVING count(*) > 1),
             s2 AS (SELECT * FROM s SEMI JOIN d USING (message_id, event, sec, email))
        SELECT count(DISTINCT (a.evidence_id, a.ordinal))
        FROM s2 a JOIN s2 b USING (message_id, event, sec, email)
        WHERE NOT list_has_any(a.evs, b.evs)""").fetchone()[0]
    unmatched = unmatched_copies(con, case, dedup) if len(_event_entries(case)) >= 2 else []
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
    # Only the analyzed records an export holds a copy of: a send only Email Logs message details or Event Webhook
    # batches hold (pack evidence covers no time) must not fill a minute the exports miss.
    held = (f"(SELECT e.* FROM sg_ev e JOIN vk_keep k USING (evidence_id, ordinal) WHERE list_has_any(k.evs, "
            f"[{', '.join(str(int(e['evidence_id'])) for e in act)}]::INTEGER[])) h" if act else "sg_ev")
    span = con.execute(f"SELECT min(ts_utc), max(ts_utc) FROM {held} WHERE ts_utc IS NOT NULL AND {where}").fetchone()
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
        combined = _empty_minutes(con, lo, hi, where, [], held)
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


def covered_minutes(intervals: list[dict], lo: datetime, hi: datetime) -> int:
    """The clock minutes of [lo, hi) that a covered interval touches, whole or in part: the minutes a send inside
    covered time can fall in."""
    n, done = 0, None
    for a, b in _union([(i["_lo"], i["_hi"]) for i in intervals]):
        a, b = max(a, lo), min(b, hi)
        if a >= b:
            continue
        first, last = _floor_minute(a), _ceil_minute(b)
        if done is not None and first < done:
            first = done
        n += max(int((last - first).total_seconds() // 60), 0)
        done = last if done is None else max(done, last)
    return n


def sends_missing_from_exports(con, case: Case, coverage: list[dict], intervals: list[dict]) -> dict:
    """'processed' records that only pack evidence holds (Email Logs message details, Event Webhook batches: no
    activity export has a copy) in time the activity exports cover completely, when no activity export holds a
    'processed' record of their message: sends the exports should hold and do not. The covered time is that of the
    exports that hold 'processed' events (an export without them cannot show a send). A record without a message ID
    cannot be compared by message and is counted apart."""
    act = [int(e["evidence_id"]) for e in _activity_entries(case)]
    from valkyrie_ir.sendgrid import sources
    packed = [e for e in _event_entries(case) if not sources.is_activity_entry(e)]
    if not act or not packed:
        return {"state": "not evaluable",
                "reason": ("no activity export is in the case" if not act else
                           "no Email Logs message detail or Event Webhook batch is in the case"),
                "records": None, "messages": None, "records_without_message_id": None, "from_utc": None,
                "to_utc": None, "evidence_ids": []}
    sends = {c["evidence_id"] for c in coverage if c["processed_records"]}
    in_export = f"list_has_any(k.evs, [{', '.join(map(str, act))}]::INTEGER[])"
    if not sends:
        # No export can show a send (no event column, or exports of other events only): nothing to compare with.
        n = con.execute(f"""SELECT count(*) FROM sg_ev e JOIN vk_keep k USING (evidence_id, ordinal)
                            WHERE e.event = 'processed' AND NOT {in_export}""").fetchone()[0]
        return {"state": "not evaluable", "reason": "no activity export holds a 'processed' event",
                "records": None, "messages": None, "records_without_message_id": None, "from_utc": None,
                "to_utc": None, "evidence_ids": [], "pack_sends": n}
    cover = _union([(i["_lo"], i["_hi"]) for i in intervals if i["complete"] and i["evidence_id"] in sends])
    con.execute("CREATE OR REPLACE TEMP TABLE vk_cover_sends (lo TIMESTAMP, hi TIMESTAMP)")
    if cover:
        con.executemany("INSERT INTO vk_cover_sends VALUES (?, ?)", cover)
    r = con.execute(f"""
        WITH held AS (SELECT DISTINCT e.message_id FROM sg_ev e JOIN vk_keep k USING (evidence_id, ordinal)
                      WHERE e.event = 'processed' AND e.message_id <> '' AND {in_export}),
             lone AS (SELECT e.evidence_id, e.message_id, e.ts_utc
                      FROM sg_ev e JOIN vk_keep k USING (evidence_id, ordinal)
                           JOIN vk_cover_sends v ON e.ts_utc >= v.lo AND e.ts_utc < v.hi
                      WHERE e.event = 'processed' AND e.ts_utc IS NOT NULL AND NOT {in_export}
                            AND coalesce(e.message_id, '') NOT IN (SELECT message_id FROM held))
        SELECT count(*) FILTER (WHERE coalesce(message_id, '') <> ''),
               count(DISTINCT message_id) FILTER (WHERE coalesce(message_id, '') <> ''),
               count(*) FILTER (WHERE coalesce(message_id, '') = ''),
               min(ts_utc), max(ts_utc), list(DISTINCT evidence_id ORDER BY evidence_id)
        FROM lone""").fetchone()
    return {"state": "evaluated", "reason": None, "records": r[0], "messages": r[1],
            "records_without_message_id": r[2], "from_utc": _iso(r[3]), "to_utc": _iso(r[4]),
            "evidence_ids": list(r[5] or [])}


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
    events = _rows(con, f"SELECT coalesce({event_shown_sql('event')}, '(no event column)') AS event, "
                        f"count(*) AS records FROM sg_ev GROUP BY 1 ORDER BY 2 DESC, 1")
    cite = {}
    for label, order in (("first_processed", "ASC"), ("last_processed", "DESC")):
        r = _rows(con, f"""SELECT ts_utc, evidence_id, ordinal, record_id, ts_raw,
                                  {ip_shown_sql("originating_ip")} AS originating_ip, message_id
                            FROM sg_ev WHERE event = 'processed' AND ts_utc IS NOT NULL
                            ORDER BY ts_utc {order}, record_id {order} LIMIT 1""")
        if r:
            r[0]["ts_utc"] = _iso(r[0]["ts_utc"])
            # A field the record's export maps but this record does not hold (a JSON record can lack a key).
            mapped = (case.by_id(r[0]["evidence_id"]) or {}).get("column_map") or {}
            lacks = [f for f in ("originating_ip", "message_id") if r[0][f] is None and f in mapped]
            if lacks:
                r[0]["not_in_record"] = lacks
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
            SELECT {ip_shown_sql("originating_ip")} AS ip, {m("event = 'processed'", "processed")},
                   count(*) AS records, {rwe},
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
            SELECT coalesce({event_shown_sql('e.event')}, '(no event column)') AS event, v.redacted AS reason,
                   count(*) AS records
            FROM sg_ev e JOIN vk_reason v USING (reason) WHERE e.reason <> ''
            GROUP BY 1, 2 ORDER BY records DESC, 1, 2""", top, times=()),
        # outbound_ip and outbound_ip_type are evidence text too: shown as originating_ip values are.
        "outbound_ips": _inventory(con, f"""
            SELECT {ip_shown_sql("outbound_ip")} AS ip, coalesce({text_shown_sql("outbound_ip_type")}, '') AS ip_type,
                   count(*) AS records, min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM sg_ev WHERE outbound_ip <> '' GROUP BY 1, 2 ORDER BY records DESC, 1, 2""", top),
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
               count(*) FILTER (WHERE event = 'processed') AS processed_records,
               count(*) FILTER (WHERE event = 'processed' AND coalesce(message_id, '') = '') AS processed_without_id
        FROM sg_ev WHERE ts_utc IS NOT NULL GROUP BY 1""")}
    act_ids = [int(e["evidence_id"]) for e in _activity_entries(case)]
    in_export = f"list_has_any(k.evs, [{', '.join(map(str, act_ids))}]::INTEGER[])" if act_ids else "false"
    # Minutes with sends: of the sends an activity export holds, inside the time the exports cover, so that they
    # are never more than the covered minutes next to them.
    send_minutes = dict(con.execute(f"""
        SELECT CAST(e.ts_utc AS DATE), count(DISTINCT date_trunc('minute', e.ts_utc))
        FROM sg_ev e JOIN vk_keep k USING (evidence_id, ordinal)
        JOIN (SELECT lo, hi FROM vk_cover WHERE NOT complete) v ON e.ts_utc >= v.lo AND e.ts_utc < v.hi
        WHERE e.event = 'processed' AND e.ts_utc IS NOT NULL AND {in_export} GROUP BY 1""").fetchall())
    # Sends in time no export covers (vk_cover rows with complete = false are the union of every covered interval):
    # for example at the last instant of an export cut off by the cap, or outside a wrongly recorded window.
    outside = dict(con.execute("""
        SELECT CAST(e.ts_utc AS DATE), count(*) FROM sg_ev e
        LEFT JOIN (SELECT lo, hi FROM vk_cover WHERE NOT complete) v ON e.ts_utc >= v.lo AND e.ts_utc < v.hi
        WHERE e.event = 'processed' AND e.ts_utc IS NOT NULL AND v.lo IS NULL GROUP BY 1""").fetchall())
    # Sends that only pack evidence holds (Email Logs message details, Event Webhook batches: no activity export has
    # a copy, or a 'processed' record of their message under another time or with other values) and that lie
    # outside the time the exports cover: pack evidence covers no time.
    from valkyrie_ir.sendgrid import sources
    pack_ids = [e["evidence_id"] for e in _event_entries(case) if not sources.is_activity_entry(e)]
    con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_export_sends AS
                    SELECT DISTINCT e.message_id FROM sg_ev e JOIN vk_keep k USING (evidence_id, ordinal)
                    WHERE e.event = 'processed' AND e.message_id <> '' AND {in_export}""")
    lone = (f"e.event = 'processed' AND e.ts_utc IS NOT NULL AND NOT {in_export} "
            f"AND coalesce(e.message_id, '') NOT IN (SELECT message_id FROM vk_export_sends)")
    pack_sends = dict(con.execute(f"""
        SELECT CAST(e.ts_utc AS DATE), count(*) FROM sg_ev e JOIN vk_keep k USING (evidence_id, ordinal)
        LEFT JOIN (SELECT lo, hi FROM vk_cover WHERE NOT complete) v ON e.ts_utc >= v.lo AND e.ts_utc < v.hi
        WHERE {lone} AND v.lo IS NULL GROUP BY 1""").fetchall()) if pack_ids else {}
    # The same, wherever they lie: the day's figure counts them, so it is not what the exports alone hold.
    pack_all = dict(con.execute(f"""
        SELECT CAST(e.ts_utc AS DATE), count(*) FROM sg_ev e JOIN vk_keep k USING (evidence_id, ordinal)
        WHERE {lone} GROUP BY 1""").fetchall()) if pack_ids else {}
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
        cover_min = covered_minutes(intervals, d0, d1)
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
            mins = send_minutes.get(day, 0)
            row["activity_minutes_with_sends"] = mins
            limits = [f"evidence {i} ({uncountable[i]})" for i in day_ids.get(day, []) if i in uncountable]
            limits += [f"evidence {i} ({why})" for i, why in sorted(gaps_in.items()) if i not in uncountable]
            without_id = pd.get("processed_without_id", 0)
            if without_id:
                limits.append(f"{without_id:,} 'processed' record(s) without a message_id")
            from_packs = pack_sends.get(day, 0)
            if pack_all.get(day):
                row["activity_sends_from_other_evidence"] = pack_all[day]
            if from_packs:
                limits.append(f"{from_packs:,} 'processed' record(s) on this day come from Email Logs message "
                              f"details or Event Webhook batches, which do not cover time: they can miss messages")
            if pack_all.get(day, 0) > from_packs:
                limits.append(f"{pack_all[day] - from_packs:,} 'processed' record(s) on this day are held only by "
                              f"Email Logs message details or Event Webhook batches although they lie in time the "
                              f"exports cover, so the exports can miss more")
            if not cover_min and sends > from_packs:
                limits.append(f"no export covers this day, yet the exports hold {sends - from_packs:,} 'processed' "
                              f"record(s) on it (check the recorded requested windows)")
            elif cover_min and outside.get(day, 0) > from_packs:
                limits.append(f"{outside[day] - from_packs:,} 'processed' record(s) on this day lie outside the time "
                              f"the exports cover (for example at the last instant of an export cut off by the cap, "
                              f"or outside a recorded requested window)")
            row["activity_count_is"] = "lower bound" if limits else "exact"
            text = (f"exports cover {cover_min:,} of 1,440 minutes of this UTC day (whole or in part) and have send "
                    f"events in {mins:,} of them")
            row["comparison"] = (f"lower bound, not counted: {'; '.join(limits)}. " + text[0].upper() + text[1:]
                                 if limits else text)
        elif stype == "subuser" and has_subuser:
            a = sub_rows.get((day, sname))
            row["activity_processed_messages"] = a["messages"] if a else 0
            lower = (avail["subuser"]["state"] == "some" or any(i in uncountable for i in day_ids.get(day, []))
                     or bool(gaps_in) or not cover_min or bool(outside.get(day)) or bool(pack_sends.get(day)))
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
    from valkyrie_ir.sendgrid import sources
    packed = [e for e in case.evidence if e.get("role") == "parsed" and sources.pack_for(e.get("source_type") or "")]
    if not act and packed:
        pass   # analyze() writes this item (no_export_item) once the packs' blocks say what the report still holds
    elif not act:
        add("No activity export has been parsed in this case, so there is nothing to analyze. Intake the Email "
            "Activity CSV exports with --source sendgrid-activity-csv (exports in JSON with --source "
            "sendgrid-activity-json).")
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
    miss = cross.get("sends_missing_from_exports") or {}
    if miss.get("records") or miss.get("records_without_message_id"):
        ids = ", ".join(map(str, miss["evidence_ids"]))
        parts = []
        if miss["records"]:
            parts.append(f"{miss['records']:,} 'processed' record(s) of {miss['messages']:,} message(s)")
        if miss["records_without_message_id"]:
            parts.append(f"{miss['records_without_message_id']:,} 'processed' record(s) without a message ID")
        add(f"{' and '.join(parts)} between {miss['from_utc']} and {miss['to_utc']} are held only by Email Logs "
            f"message details or Event Webhook batches (evidence {ids}), in time the activity exports cover "
            f"completely, and no activity export holds a 'processed' record of "
            + ("their message" if miss["records"] else "them")
            + ": the exports miss these sends, or a filter recorded for an export (§2) leaves them out.")
    if miss.get("pack_sends"):
        add(f"Whether the activity exports miss sends is not evaluable: {miss['reason']}, while Email Logs message "
            f"details or Event Webhook batches hold {miss['pack_sends']:,} 'processed' record(s) that no export has "
            f"a copy of.")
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
               "where both copies fill them; each analyzed record takes every field from whichever copy fills it "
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
                        f"export covers this day, so the exports hold no record of them (§10).")
            elif r["scope"] == "global" and r.get("processed_delta") is not None and (
                    r["stats_processed"] or r["activity_processed_messages"]):
                lower = r.get("activity_count_is") == "lower bound"
                part = r.get("activity_minutes_covered", 1440) < 1440
                other = r.get("activity_sends_from_other_evidence")
                who = ("the activity evidence (the exports, and Email Logs message details or Event Webhook batches "
                       f"for {other:,} 'processed' record(s)) holds" if other else "the exports hold")
                if not r["stats_processed"]:
                    # The statistics state no send on a day the evidence holds sends on: the two do not describe
                    # the same sends (a share of zero is not computed).
                    add(f"SendGrid statistics: 0 messages processed on {r['day']}, yet {who} "
                        f"{'at least ' if lower else ''}{r['activity_processed_messages']:,} message(s) with a "
                        f"'processed' record on that day (§10): the statistics file and the activity evidence do "
                        f"not describe the same sends.")
                    continue
                share = r["activity_processed_messages"] / r["stats_processed"] * 100
                covered = ("the case holds no activity export" if not act else
                           f"the exports cover only {r['activity_minutes_covered']:,} of its 1,440 minutes")
                add(f"SendGrid statistics: {r['stats_processed']:,} messages processed on {r['day']}; {who} "
                    f"{'at least ' if lower else ''}{r['activity_processed_messages']:,} ({share:.1f}%)"
                    + (f", and {covered}" if part and (other or not act) else
                       f", and cover only {r['activity_minutes_covered']:,} of its 1,440 minutes" if part else "")
                    + (" (§10 says why this is a lower bound)." if lower else "."),
                    lower or part or r["processed_delta"] != 0)
            elif r["scope"] == "global" and r["stats_processed"] and r["comparison"].startswith("not evaluable"):
                add(f"SendGrid statistics: {r['stats_processed']:,} messages processed on {r['day']}; the exports "
                    f"cannot be compared ({r['comparison']}).")
        if rec["conflicts"]:
            add(f"{len(rec['conflicts']):,} statistics value(s) differ between Stats API pulls (§10).")
    return out


INTAKE_EXPORTS = ("Intake the Email Activity CSV exports with --source sendgrid-activity-csv (exports in JSON with "
                  "--source sendgrid-activity-json).")


def no_export_item(case: Case, summary: dict, rec: dict | None, blocks: dict) -> dict | None:
    """The section 1 item of a case that holds pack evidence and no activity export. With analyzed records (Email
    Logs message details, Event Webhook batches) it needs attention: those records cover no time, so their counts
    are lower bounds and a missing send cannot be detected. Without any, it names what §4 and §10 still hold, when
    that part has content."""
    from valkyrie_ir.sendgrid import sources
    packed = [e for e in case.evidence if e.get("role") == "parsed" and sources.pack_for(e.get("source_type") or "")]
    if _activity_entries(case) or not packed:
        return None
    n = summary["totals"]["records"]
    logs, cfg = blocks.get("email_logs") or {}, blocks.get("config") or {}
    inventory = bool((logs.get("inventory") or {}).get("days"))   # the blocks as the packs' analyze returns them
    stats = bool(rec and rec.get("rows"))
    changes = bool(cfg.get("timeline"))
    if n:
        own = [w for w, on in (("the message counts of the Email Logs searches", inventory),
                               ("SendGrid's own statistics", stats)) if on]
        text = (f"No activity export is in the case: the {n:,} analyzed record(s) come from Email Logs message "
                f"details or Event Webhook batches (evidence "
                f"{', '.join(str(e['evidence_id']) for e in _event_entries(case))}), which cover no time. Every "
                f"count of activity records in §4 to §10 is a lower bound, and sends this evidence does not hold "
                f"cannot be detected as missing.")
        if own:
            joined = " and ".join(own)
            text += (f" {joined[0].upper()}{joined[1:]} in §10 are not counted from activity records, so this does "
                     f"not apply to them.")
        return {"text": f"{text} {INTAKE_EXPORTS}", "attention": True}
    still = []
    if changes:
        still.append("§4 lists the account changes with a known time")
    if inventory or stats:
        still.append("§10 holds " + " and ".join(w for w, on in (("the Email Logs inventory", inventory),
                                                                 ("SendGrid's statistics", stats)) if on))
    text = ("No activity export is in the case and no other evidence holds activity records, so the timeline, "
            "sources, content, recipient and targeting parts of §4 to §9 hold no activity records."
            + (f" {'; '.join(still)[0].upper()}{'; '.join(still)[1:]}." if still else "")
            + " The other evidence in the case is reported in its own parts.")
    return {"text": f"{text} {INTAKE_EXPORTS}", "attention": False}


def cannot_see(case: Case, coverage: list[dict], cross: dict, summary: dict, avail: dict,
               key_records: int | None = None) -> list[str]:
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
    # key_records: the analyzed records that hold an API key ID (also those that take it from pack evidence, such
    # as an Email Logs message detail); None when not counted.
    if not key_records and (avail["api_key_id"]["state"] == "none" or (key_states and all(
            s["state"] == "not_in_export" or s.get("populated", 0) == 0 for s in key_states))):
        out.append("Which API key sent each message: api_key_id is absent or empty in every exported record. Any "
                   "attribution to a key rests on the filter used to make each export (recorded in §2 and §3), "
                   "not on the rows.")
    elif key_records and key_states and all(
            s["state"] == "not_in_export" or s.get("populated", 0) == 0 for s in key_states):
        out.append(f"Which API key sent the messages that only the activity exports hold: api_key_id is absent or "
                   f"empty in every exported record, and {key_records:,} analyzed record(s) take it from other "
                   f"evidence of the same events (§5).")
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


REJECT_TEXT_KEPT = 10_000   # activity_json.REJECT_TEXT: characters kept of a rejected JSON record's text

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
# Every length at which the report modules cut a shown text (the literal lengths they pass to clean, code and the
# prose helpers; tests/test_valkyrie_ir_review_finish_core.py checks the list against the modules): a file's name at 60, an
# export filter at 80 (section 2) and 200 (section 3), custody at 120, an originating IP at 45, an event at 30 or 40.
# A cut is followed by ' …[truncated]'.
SHOWN_CUTS = (10, 20, 30, 40, 45, 60, 64, 80, 90, 100, 120, 140, 160, 200, 300, 400, 600, 1000, 1500)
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
                        or gate.address_lines(privacy.normalize(shown))):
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


# Text given at intake that the packs' blocks name evidence by: a configuration snapshot's label and its view (the
# subuser a snapshot or search was made on behalf of).
GIVEN_KEYS = ("snapshot", "view")


def shown_given(case: Case, gate, keys) -> dict[str, str]:
    """{text as given: text as shown} for the snapshot labels and views of the evidence whose shown form differs:
    e-mail-like text in them reads <email>, and a recipient address is withheld (_redact_tree). Two texts that
    would be shown the same are told apart by a number, so that two snapshots never read as one."""
    out: dict[str, str] = {}
    for e in case.evidence:
        for k in GIVEN_KEYS:
            v = e.get(k)
            if isinstance(v, str) and v and v not in out:
                shown = _redact_tree(v, gate, keys=keys)
                if shown != v:
                    out[v] = shown
    taken: dict[str, int] = {}
    for v in sorted(out):
        n = taken[out[v]] = taken.get(out[v], 0) + 1
        if n > 1:
            out[v] = f"{out[v]} ({n})"
    return out


def _replace_tree(v, given: dict[str, str]):
    """Every string in ``v`` (dictionary keys too) with each text of ``given`` replaced by its shown form, the
    longest text first."""
    if isinstance(v, str):
        for raw in sorted(given, key=len, reverse=True):
            if raw in v:
                v = v.replace(raw, given[raw])
        return v
    if isinstance(v, list):
        return [_replace_tree(x, given) for x in v]
    if isinstance(v, tuple):
        return tuple(_replace_tree(x, given) for x in v)
    if isinstance(v, dict):
        return {_replace_tree(k, given): _replace_tree(x, given) for k, x in v.items()}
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
    pack_findings = _unmatched_findings(coverage, cross["unmatched_copies"], case)
    intervals = covered_intervals(case, coverage)
    load_cover(con, intervals)
    cross["covered_intervals"] = [{k: v for k, v in i.items() if not k.startswith("_")} for i in intervals]
    cross["sends_missing_from_exports"] = sends_missing_from_exports(con, case, coverage, intervals)
    summary = global_summary(con, case, top, avail)
    rec = reconcile_stats(con, case, avail, coverage, intervals)
    items = headline(case, coverage, cross, summary, rec) + pack_findings
    tg = None
    if _event_entries(case):
        from valkyrie_ir.sendgrid import targeting
        targeting.build(con, avail)
        tg = targeting.analyze(con, avail, top)
        en = tg.get("enrichment") or {}
        cv = en.get("coverage") or {}
        n_s, n_d = cv.get("subjects_answers_unmatched") or 0, cv.get("domains_answers_unmatched") or 0
        if n_s or n_d:
            items.append({"text": f"{n_s:,} imported subject answer(s) and {n_d:,} domain answer(s) match no campaign or "
                                  f"organization domain of this analysis: the evidence or the grouping changed after "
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
    # The packs' blocks (sources.PACKS order: each one can read the blocks before it).
    from valkyrie_ir.sendgrid import sources
    blocks: dict = {}
    pack_cannot: list[str] = []
    for p in sources.analysis_packs():
        fn = getattr(p, "analyze", None)
        if fn is None:
            continue
        ctx = {"summary": summary, "coverage": coverage, "cross_file": cross, "reconciliation": rec,
               "targeting": tg, "field_availability": avail, "dedup": dedup, **blocks}
        block = fn(case, con, ctx, top)
        if block is not None:
            blocks[p.KEY] = block
            items += list(block.get("headline_items") or [])
            pack_cannot += list(block.get("cannot_see") or [])
    first = no_export_item(case, summary, rec, blocks)
    if first:
        items.insert(0, first)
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
    # The packs' blocks name snapshots by their label and views by the subuser given at intake: shown the same way.
    given = shown_given(case, gate, keys)
    if given:
        blocks = {k: _replace_tree(b, given) for k, b in blocks.items()}
        items, pack_cannot = _replace_tree(items, given), _replace_tree(pack_cannot, given)
    items = _redact_tree(items, gate, keys=keys)
    key_records = con.execute("SELECT count(*) FROM sg_ev WHERE api_key_id <> ''").fetchone()[0]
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
        "attention": (any(i["attention"] for i in items)
                      or not (summary["totals"]["records"] or any(b.get("has_content") for b in blocks.values()))),
        "cannot_see": _redact_tree(cannot_see(case, coverage, cross, summary, avail, key_records) + pack_cannot,
                                   gate, keys=keys),
        "has_activity": bool(summary["totals"]["records"]) or any(b.get("has_content") for b in blocks.values()),
        "privacy": names.summary(),
        "packs": list(blocks),
        **blocks,
    }
